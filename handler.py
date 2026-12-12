#!/usr/bin/env python3
# handler.py
# Production-ready backend for FreteGuard Chrome Web Store side panel

import json
import hashlib
import hmac
import re
import datetime
import decimal
import statistics
import urllib.parse
from typing import Dict, Any, Optional

try:
    import httpx  # optional live API calls
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore


# --------------------------------------------------------------------------- #
# Domain helpers
# --------------------------------------------------------------------------- #

def _mod11_check(number: str) -> bool:
    """
    Validate Brazilian CPF (11 digits) or CNPJ (14 digits) using Mod‑11 checksum.
    Returns False for sequences of equal digits (common fake numbers).
    """
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) == 11:  # CPF
        if len(set(digits)) == 1:
            return False
        # first check digit
        sum1 = sum(d * w for d, w in zip(digits[:9], range(10, 1, -1)))
        r1 = (sum1 * 10) % 11
        r1 = 0 if r1 == 10 else r1
        if r1 != digits[9]:
            return False
        # second check digit
        sum2 = sum(d * w for d, w in zip(digits[:10], range(11, 1, -1)))
        r2 = (sum2 * 10) % 11
        r2 = 0 if r2 == 10 else r2
        return r2 == digits[10]
    elif len(digits) == 14:  # CNPJ
        if len(set(digits)) == 1:
            return False
        weights1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
        sum1 = sum(d * w for d, w in zip(digits[:12], weights1))
        r1 = sum1 % 11
        d13 = 0 if r1 < 2 else 11 - r1
        if d13 != digits[12]:
            return False
        weights2 = [6] + weights1
        sum2 = sum(d * w for d, w in zip(digits[:13], weights2))
        r2 = sum2 % 11
        d14 = 0 if r2 < 2 else 11 - r2
        return d14 == digits[13]
    return False


def _crc16_ccitt(data: bytes) -> int:
    """
    Compute CRC‑16‑CCITT (0x1021) for PIX BRCode.
    """
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _hmac_verify(secret: str, payload: Dict[str, Any], signature: str) -> bool:
    """
    Verify HMAC‑SHA256 signature of JSON payload.
    """
    msg = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    expected = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def _safe_decimal(val: Any) -> decimal.Decimal:
    """
    Convert value to Decimal safely, treating None or blank as 0.
    """
    if val is None or (isinstance(val, str) and not val.strip()):
        return decimal.Decimal("0")
    try:
        return decimal.Decimal(str(val))
    except Exception:
        return decimal.Decimal("0")


def _safe_div(numerator: decimal.Decimal, denominator: decimal.Decimal) -> decimal.Decimal:
    """
    Safe division, returns Decimal('0.00') if denominator is zero.
    """
    if denominator == 0:
        return decimal.Decimal("0.00")
    return (numerator / denominator).quantize(decimal.Decimal("0.0001"))


def _now_utc_iso() -> str:
    """
    Returns current UTC time in ISO‑8601 format with trailing Z.
    """
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------- #
# Core actions
# --------------------------------------------------------------------------- #

def calculate_freight_margin_impact(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compute margin impact of freight on the product's sale price.
    """
    sale = _safe_decimal(payload.get("product_sale_price_brl"))
    freight = _safe_decimal(payload.get("current_freight_cost_brl"))
    marketplace_fee = (sale * decimal.Decimal("0.10")).quantize(decimal.Decimal("0.01"))
    taxes = (sale * decimal.Decimal("0.07")).quantize(decimal.Decimal("0.01"))
    net = (sale - marketplace_fee - taxes - freight).quantize(decimal.Decimal("0.01"))
    margin_pct = decimal.Decimal("0.00")
    if sale != 0:
        margin_pct = (net / sale * decimal.Decimal("100")).quantize(decimal.Decimal("0.01"))
    return {
        "sale_price_brl": float(sale),
        "freight_cost_brl": float(freight),
        "marketplace_fee_brl": float(marketplace_fee),
        "taxes_brl": float(taxes),
        "net_margin_brl": float(net),
        "net_margin_pct": float(margin_pct),
        "status": "computed",
    }


def _estimate_freight_via_api(
    origin: str, destination: str, weight: float, volume: float, carrier: str
) -> Optional[float]:
    """
    Estimate freight cost using carrier API if the optional httpx library is present.
    """
    if not httpx:
        return None
    url = f"https://api.{carrier.lower()}.com/estimate"
    params = {
        "origin": origin,
        "destination": destination,
        "weight": weight,
        "volume": volume,
    }
    try:
        resp = httpx.get(url, params=params, timeout=5.0)
        resp.raise_for_status()
        data = resp.json()
        return float(data.get("estimated_cost_brl", 0))
    except Exception:
        return None


def audit_carrier_rate_discrepancies(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compare the current freight cost with an estimated cost from the carrier.
    """
    weight = float(payload.get("product_weight_kg", 0))
    volume = float(payload.get("product_volume_cm3", 0))
    estimate = _estimate_freight_via_api(
        str(payload.get("origin_zip", "")),
        str(payload.get("destination_zip", "")),
        weight,
        volume,
        str(payload.get("carrier_selected", "")),
    )
    current = _safe_decimal(payload.get("current_freight_cost_brl"))
    if estimate is None:
        return {"status": "estimate_unavailable", "current_freight_brl": float(current)}
    estimate_dec = _safe_decimal(estimate)
    diff = (current - estimate_dec).quantize(decimal.Decimal("0.01"))
    diff_pct = decimal.Decimal("0.00")
    if current != 0:
        diff_pct = (diff / current * decimal.Decimal("100")).quantize(decimal.Decimal("0.01"))
    return {
        "current_freight_brl": float(current),
        "estimated_freight_brl": float(estimate_dec),
        "difference_brl": float(diff),
        "difference_pct": float(diff_pct),
        "status": "audit_complete",
    }


def generate_logistics_savings_report(payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Estimate potential savings by optimizing weight, volume, or carrier choice.
    """
    weight = float(payload.get("product_weight_kg", 0))
    volume = float(payload.get("product_volume_cm3", 0))
    freight = _safe_decimal(payload.get("current_freight_cost_brl"))
    potential_savings = decimal.Decimal("0.00")
    recommendations: list[str] = []

    if weight > 5:
        savings = (freight * decimal.Decimal("0.15")).quantize(decimal.Decimal("0.01"))
        potential_savings += savings
        recommendations.append("Consolidate shipments to reduce weight.")
    if volume > 2000:
        savings = (freight * decimal.Decimal("0.10")).quantize(decimal.Decimal("0.01"))
        potential_savings += savings
        recommendations.append("Optimize packaging to reduce volume.")
    status = "savings_possible" if recommendations else "no_savings"
    return {
        "current_freight_brl": float(freight),
        "potential_savings_brl": float(potential_savings),
        "recommendations": recommendations,
        "status": status,
    }


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def execute_action(action: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """
    Execute a FreteGuard action, performing optional HMAC verification and
    attaching a sync stub when an access token is supplied.
    """
    required = {
        "product_weight_kg",
        "product_volume_cm3",
        "origin_zip",
        "destination_zip",
        "carrier_selected",
        "current_freight_cost_brl",
        "product_sale_price_brl",
    }
    if not isinstance(payload, dict) or not required.issubset(payload.keys()):
        raise ValueError("Missing required payload fields")

    sig = tenant_ctx.get("hmac_signature")
    secret = tenant_ctx.get("hmac_secret")
    if sig and secret and not _hmac_verify(secret, payload, sig):
        raise ValueError("Invalid HMAC signature")

    if action == "calculate_freight_margin_impact":
        result = calculate_freight_margin_impact(payload)
    elif action == "audit_carrier_rate_discrepancies":
        result = audit_carrier_rate_discrepancies(payload)
    elif action == "generate_logistics_savings_report":
        result = generate_logistics_savings_report(payload)
    else:
        result = {"status": "unknown_action", "payload": payload}

    if tenant_ctx.get("access_token") and httpx:
        result["sync"] = {
            "endpoint": "https://api.chrome_extension.com/tenant_sync",
            "token": tenant_ctx["access_token"],
            "timestamp": _now_utc_iso(),
        }
    return result


def handle_webhook(event_type: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """
    Process incoming Chrome Extension webhook events, mapping them to actions.
    """
    mapping = {
        "orders/paid": "calculate_freight_margin_impact",
        "orders/created": "audit_carrier_rate_discrepancies",
        "order.created": "audit_carrier_rate_discrepancies",
        "invoice.payment_failed": "generate_logistics_savings_report",
        "PAYMENT_OVERDUE": "generate_logistics_savings_report",
    }
    action = mapping.get(event_type, "unknown_action")
    data = payload.get("order", payload) if isinstance(payload, dict) else {}
    try:
        result = execute_action(action, data, tenant_ctx)
    except Exception as exc:
        result = {"status": "error", "error": str(exc)}
    return {
        "handled": True,
        "event_type": event_type,
        "action": action,
        "result": result,
    }