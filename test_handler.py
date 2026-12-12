import pytest
from handler import execute_action, handle_webhook

DEFAULT_PAYLOAD = {
    "product_weight_kg": 2.5,
    "product_volume_cm3": 1500,
    "origin_zip": "01310-100",
    "destination_zip": "30130-100",
    "carrier_selected": "Correios",
    "current_freight_cost_brl": 45.9,
    "product_sale_price_brl": 120.0,
}

def test_calculate_freight_margin_impact_default():
    tenant_ctx = {}
    result = execute_action("calculate_freight_margin_impact", DEFAULT_PAYLOAD, tenant_ctx)
    assert isinstance(result, dict)
    assert result["status"] == "computed"
    assert result["sale_price_brl"] == 120.0
    assert result["freight_cost_brl"] == 45.9
    # 10% marketplace fee
    assert result["marketplace_fee_brl"] == pytest.approx(12.0)
    # 7% taxes
    assert result["taxes_brl"] == pytest.approx(8.4)
    # net = 120 - 12 - 8.4 - 45.9 = 53.7
    assert result["net_margin_brl"] == pytest.approx(53.7)
    # margin_pct = (53.7 / 120) * 100 = 44.75
    assert result["net_margin_pct"] == pytest.approx(44.75)
    # No sync key unless access_token present
    assert "sync" not in result

def test_audit_and_savings_edge_cases():
    # Edge case: high weight, high volume, high freight, high sale price
    payload = {
        "product_weight_kg": 12.0,
        "product_volume_cm3": 5000,
        "origin_zip": "04001-001",
        "destination_zip": "20010-000",
        "carrier_selected": "Jadlog",
        "current_freight_cost_brl": 350.0,
        "product_sale_price_brl": 2000.0,
    }
    tenant_ctx = {}

    # Test audit_carrier_rate_discrepancies with httpx unavailable (estimate_unavailable)
    result_audit = execute_action("audit_carrier_rate_discrepancies", payload, tenant_ctx)
    assert result_audit["status"] == "estimate_unavailable"
    assert result_audit["current_freight_brl"] == 350.0
    assert "estimated_freight_brl" not in result_audit

    # Test generate_logistics_savings_report
    result_savings = execute_action("generate_logistics_savings_report", payload, tenant_ctx)
    assert result_savings["status"] == "savings_possible"
    assert result_savings["current_freight_brl"] == 350.0
    # 15% for weight > 5kg, 10% for volume > 2000cm3
    expected_savings = round(350.0 * 0.15 + 350.0 * 0.10, 2)
    assert result_savings["potential_savings_brl"] == pytest.approx(expected_savings)
    assert isinstance(result_savings["recommendations"], list)
    assert "Consolidate shipments to reduce weight." in result_savings["recommendations"]
    assert "Optimize packaging to reduce volume." in result_savings["recommendations"]

def test_handle_webhook_orders_paid():
    # Simulate a webhook event for "orders/paid"
    event_type = "orders/paid"
    payload = {
        "order": {
            "product_weight_kg": 3.0,
            "product_volume_cm3": 1000,
            "origin_zip": "01000-000",
            "destination_zip": "02000-000",
            "carrier_selected": "TotalExpress",
            "current_freight_cost_brl": 60.0,
            "product_sale_price_brl": 300.0,
        }
    }
    tenant_ctx = {}
    result = handle_webhook(event_type, payload, tenant_ctx)
    assert result["handled"] is True
    assert result["event_type"] == event_type
    assert result["action"] == "calculate_freight_margin_impact"
    assert isinstance(result["result"], dict)
    assert result["result"]["status"] == "computed"
    assert result["result"]["sale_price_brl"] == 300.0
    assert result["result"]["freight_cost_brl"] == 60.0

def test_boundary_and_invalid_payloads():
    # All zero/blank values
    payload = {
        "product_weight_kg": 0,
        "product_volume_cm3": 0,
        "origin_zip": "",
        "destination_zip": "",
        "carrier_selected": "",
        "current_freight_cost_brl": 0,
        "product_sale_price_brl": 0,
    }
    tenant_ctx = {}
    result = execute_action("calculate_freight_margin_impact", payload, tenant_ctx)
    assert result["sale_price_brl"] == 0.0
    assert result["freight_cost_brl"] == 0.0
    assert result["marketplace_fee_brl"] == 0.0
    assert result["taxes_brl"] == 0.0
    assert result["net_margin_brl"] == 0.0
    assert result["net_margin_pct"] == 0.0
    assert result["status"] == "computed"

    # Missing required fields
    incomplete_payload = {"foo": 1}
    with pytest.raises(ValueError) as excinfo:
        execute_action("calculate_freight_margin_impact", incomplete_payload, tenant_ctx)
    assert "Missing required payload fields" in str(excinfo.value)

    # Invalid HMAC signature
    import json, hmac, hashlib
    secret = "topsecret"
    valid_payload = DEFAULT_PAYLOAD.copy()
    msg = json.dumps(valid_payload, separators=(",", ":"), sort_keys=True).encode()
    valid_sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    # Tampered signature
    tenant_ctx_bad = {"hmac_signature": "deadbeef", "hmac_secret": secret}
    with pytest.raises(ValueError) as excinfo2:
        execute_action("calculate_freight_margin_impact", valid_payload, tenant_ctx_bad)
    assert "Invalid HMAC signature" in str(excinfo2.value)

    # Valid HMAC signature
    tenant_ctx_good = {"hmac_signature": valid_sig, "hmac_secret": secret}
    result = execute_action("calculate_freight_margin_impact", valid_payload, tenant_ctx_good)
    assert result["status"] == "computed"

def test_handle_webhook_unknown_event_and_error():
    # Unknown event type
    event_type = "unknown_event"
    payload = DEFAULT_PAYLOAD.copy()
    tenant_ctx = {}
    result = handle_webhook(event_type, payload, tenant_ctx)
    assert result["handled"] is True
    assert result["event_type"] == event_type
    assert result["action"] == "unknown_action"
    assert result["result"]["status"] == "unknown_action"
    assert result["result"]["payload"] == payload

    # Payload is not a dict (should handle gracefully)
    result2 = handle_webhook("orders/paid", None, tenant_ctx)
    assert result2["handled"] is True
    assert result2["result"]["status"] == "error"
    assert "Missing required payload fields" in result2["result"]["error"]