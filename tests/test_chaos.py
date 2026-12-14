import pytest

from paygate_lab.chaos import (
    ChaosConfig,
    GatewayEvent,
    default_events,
    event_body,
    run_scenario,
)

CLEAN = ChaosConfig(duplicate_rate=0.0, drop_rate=0.0, reorder_rate=0.0, tamper_rate=0.0)


def test_scenario_is_deterministic():
    first = run_scenario(ChaosConfig(seed=11))
    second = run_scenario(ChaosConfig(seed=11))
    assert first == second
    assert first["passed"] is True


def test_clean_delivery_completes_expected_state():
    report = run_scenario(CLEAN)
    assert report["passed"] is True
    assert report["complete"] is True
    assert report["counts"]["deliveries"] == 3
    assert report["counts"]["rejected"] == 0
    payment = report["payment"]
    assert payment["state"] == "partially_refunded"
    assert payment["authorized_minor"] == 12_500
    assert payment["captured_minor"] == 12_500
    assert payment["refunded_minor"] == 3_000
    assert report["applied_sequences"] == [1, 2, 3]


def test_duplicates_and_reorder_are_handled():
    report = run_scenario(ChaosConfig(seed=7))
    assert report["passed"] is True
    assert report["complete"] is True
    assert report["counts"]["duplicate_deliveries"] > 0
    assert report["counts"]["replayed"] > 0
    assert report["payment"]["refunded_minor"] == 3_000


def test_drops_leave_the_scenario_incomplete_but_consistent():
    report = run_scenario(ChaosConfig(seed=7, drop_rate=0.5))
    assert report["passed"] is True
    assert report["complete"] is False
    assert report["payment"]["refunded_minor"] <= report["payment"]["captured_minor"]
    assert report["payment"]["captured_minor"] <= report["payment"]["authorized_minor"]


def test_dropping_everything_is_safe():
    report = run_scenario(ChaosConfig(seed=3, drop_rate=1.0))
    assert report["counts"]["deliveries"] == 0
    assert report["complete"] is False
    assert report["payment"]["state"] == "created"
    assert report["passed"] is True


def test_tampered_deliveries_are_rejected():
    report = run_scenario(ChaosConfig(seed=7, tamper_rate=0.5))
    assert report["counts"]["rejected"] > 0
    assert report["passed"] is True


def test_over_refund_is_caught_as_a_processing_error():
    events = [
        GatewayEvent("e1", 1, "authorize", 1000),
        GatewayEvent("e2", 2, "capture", 1000),
        GatewayEvent("e3", 3, "refund", 1500),
    ]
    report = run_scenario(CLEAN, events, amount_minor=1000)
    assert report["errors"]
    assert report["passed"] is False
    assert report["payment"]["captured_minor"] <= 1000


def test_out_of_order_sequences_are_buffered():
    events = default_events(5000, 500)
    config = ChaosConfig(seed=2, duplicate_rate=0.0, reorder_rate=0.9)
    report = run_scenario(config, events, amount_minor=5000)
    assert report["passed"] is True
    assert report["complete"] is True
    assert report["applied_sequences"] == [1, 2, 3]


def test_invalid_config_and_event_body():
    for kwargs in ({"duplicate_rate": 1.5}, {"drop_rate": -0.1}, {"retry_delay": -1}):
        with pytest.raises(ValueError):
            ChaosConfig(**kwargs)
    body = event_body(GatewayEvent("e1", 1, "authorize", 100))
    assert body == b'{"amount_minor":100,"event_id":"e1","kind":"authorize","sequence":1}'


def test_invariant_payload_shape():
    report = run_scenario(CLEAN)
    assert report["passed"] is True
    names = {item["name"] for item in report["invariants"]}
    assert names == {
        "no_over_authorization",
        "no_over_capture",
        "no_over_refund",
        "no_duplicate_effects",
        "no_processing_errors",
        "complete_final_state",
    }
    assert all(item["passed"] for item in report["invariants"])
