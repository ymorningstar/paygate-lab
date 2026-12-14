"""Deterministic webhook-delivery chaos: duplicates, drops, reorder, tampering.

The consumer verifies every delivery against its own clock, buffers out-of-order
sequences, deduplicates by event id, and applies operations through the
idempotency store. Invariants are asserted after every run.
"""

from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass

from paygate_lab.payments import PaymentError, PaymentService
from paygate_lab.signing import sign, verify
from paygate_lab.store import IdempotencyStore

LAB_SECRET = "lab_webhook_secret_2026"
BASE_CLOCK = 1_700_000_000


@dataclass(frozen=True)
class GatewayEvent:
    event_id: str
    sequence: int
    kind: str  # authorize | capture | refund
    amount_minor: int


@dataclass(frozen=True)
class Delivery:
    delivery_id: str
    event: GatewayEvent
    header: str
    send_at: float


@dataclass(frozen=True)
class ChaosConfig:
    seed: int = 7
    duplicate_rate: float = 0.35
    drop_rate: float = 0.0
    reorder_rate: float = 0.30
    tamper_rate: float = 0.0
    retry_delay: float = 2.0
    reorder_window: float = 20.0

    def __post_init__(self) -> None:
        for name in ("duplicate_rate", "drop_rate", "reorder_rate", "tamper_rate"):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be within [0, 1]")
        if self.retry_delay < 0 or self.reorder_window < 0:
            raise ValueError("delays must be non-negative")


def event_body(event: GatewayEvent) -> bytes:
    return json.dumps(asdict(event), sort_keys=True, separators=(",", ":")).encode("utf-8")


def default_events(amount_minor: int = 12_500, refund_minor: int = 3_000) -> list[GatewayEvent]:
    return [
        GatewayEvent("evt_auth_001", 1, "authorize", amount_minor),
        GatewayEvent("evt_capture_001", 2, "capture", amount_minor),
        GatewayEvent("evt_refund_001", 3, "refund", refund_minor),
    ]


def build_deliveries(events: list[GatewayEvent], config: ChaosConfig) -> list[Delivery]:
    rng = random.Random(config.seed)
    deliveries: list[Delivery] = []
    for index, event in enumerate(events):
        if rng.random() < config.drop_rate:
            continue
        copies = 2 if rng.random() < config.duplicate_rate else 1
        signed_at = BASE_CLOCK + index
        for copy in range(copies):
            send_at = float(signed_at)
            if copy > 0:
                send_at += config.retry_delay + rng.random() * config.reorder_window
            if rng.random() < config.reorder_rate:
                send_at = BASE_CLOCK + rng.random() * config.reorder_window
            header = sign(LAB_SECRET, event_body(event), timestamp=signed_at)
            if rng.random() < config.tamper_rate:
                header = header[:-1] + ("0" if header[-1] != "0" else "1")
            deliveries.append(Delivery(f"dlv_{len(deliveries):04d}", event, header, send_at))
    deliveries.sort(key=lambda delivery: (delivery.send_at, delivery.delivery_id))
    return deliveries


def _invariant(name: str, passed: bool, detail: str) -> dict:
    return {"name": name, "passed": passed, "detail": detail}


def run_scenario(
    config: ChaosConfig | None = None,
    events: list[GatewayEvent] | None = None,
    *,
    payment_id: str = "pay_lab_001",
    amount_minor: int = 12_500,
) -> dict:
    config = config or ChaosConfig()
    events = events or default_events(amount_minor)

    store = IdempotencyStore(":memory:")
    service = PaymentService(store)
    service.create(payment_id, amount_minor, "USD")
    deliveries = build_deliveries(events, config)

    applied: set[int] = set()
    pending: dict[int, GatewayEvent] = {}
    errors: list[dict] = []
    counts = {"deliveries": len(deliveries), "verified": 0, "rejected": 0, "replayed": 0, "duplicate_deliveries": 0}
    current = 1

    for delivery in deliveries:
        event = delivery.event
        checked = verify(LAB_SECRET, delivery.header, event_body(event), now=delivery.send_at)
        if not checked.valid:
            counts["rejected"] += 1
            continue
        counts["verified"] += 1

        if event.sequence in applied:
            counts["duplicate_deliveries"] += 1
            result = service.execute(
                event.kind, payment_id, f"evt:{event.event_id}", event.amount_minor,
                request_bytes=event_body(event),
            )
            if result.get("replayed"):
                counts["replayed"] += 1
            else:  # pragma: no cover - would mean the store lost a completed key
                errors.append({"event": event.event_id, "error": "duplicate was not replayed"})
            continue

        if event.sequence in pending:
            counts["duplicate_deliveries"] += 1
            continue
        pending[event.sequence] = event

        while current in pending:
            ready = pending.pop(current)
            try:
                service.execute(
                    ready.kind, payment_id, f"evt:{ready.event_id}", ready.amount_minor,
                    request_bytes=event_body(ready),
                )
                applied.add(ready.sequence)
            except PaymentError as exc:
                errors.append({"event": ready.event_id, "error": exc.code})
            current += 1

    payment = service.snapshot(payment_id)
    expected_authorized = sum(e.amount_minor for e in events if e.kind == "authorize")
    expected_captured = sum(e.amount_minor for e in events if e.kind == "capture")
    expected_refunded = sum(e.amount_minor for e in events if e.kind == "refund")
    complete = applied == {event.sequence for event in events}
    if expected_refunded == 0:
        expected_state = "captured"
    elif expected_refunded == expected_captured:
        expected_state = "refunded"
    else:
        expected_state = "partially_refunded"

    invariants = [
        _invariant("no_over_authorization", payment["authorized_minor"] <= payment["amount_minor"],
                   f"authorized {payment['authorized_minor']} ≤ amount {payment['amount_minor']}"),
        _invariant("no_over_capture", payment["captured_minor"] <= payment["authorized_minor"],
                   f"captured {payment['captured_minor']} ≤ authorized {payment['authorized_minor']}"),
        _invariant("no_over_refund", payment["refunded_minor"] <= payment["captured_minor"],
                   f"refunded {payment['refunded_minor']} ≤ captured {payment['captured_minor']}"),
        _invariant("no_duplicate_effects", len(applied) == len(set(applied)),
                   f"{len(applied)} unique sequences applied"),
        _invariant("no_processing_errors", not errors, f"{len(errors)} errors"),
        _invariant(
            "complete_final_state",
            (not complete) or (
                payment["state"] == expected_state
                and payment["authorized_minor"] == expected_authorized
                and payment["captured_minor"] == expected_captured
                and payment["refunded_minor"] == expected_refunded
            ),
            "all events applied" if complete else f"applied {sorted(applied)} of {len(events)}",
        ),
    ]
    passed = all(item["passed"] for item in invariants)
    return {
        "config": asdict(config),
        "counts": counts,
        "applied_sequences": sorted(applied),
        "complete": complete,
        "pending_sequences": sorted(pending),
        "payment": payment,
        "invariants": invariants,
        "passed": passed,
        "errors": errors,
    }
