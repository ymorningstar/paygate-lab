"""Small, strict payment state machine with idempotent operations.

Amounts are integer minor units (cents, piastres, …). Floats are rejected on
purpose: money in binary floating point is a bug factory.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import asdict, dataclass

from paygate_lab.store import IdempotencyStore, fingerprint_body

CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
MAX_AMOUNT_MINOR = 10**12
STATES = (
    "created",
    "authorized",
    "captured",
    "partially_refunded",
    "refunded",
    "voided",
)


class PaymentError(ValueError):
    """Machine-readable payment failure."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        super().__init__(message or code)


@dataclass
class Payment:
    id: str
    amount_minor: int
    currency: str
    state: str = "created"
    authorized_minor: int = 0
    captured_minor: int = 0
    refunded_minor: int = 0
    version: int = 0

    def snapshot(self) -> dict:
        return asdict(self)


def _check_amount(amount: int, field: str = "amount") -> int:
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise PaymentError("invalid_amount", f"{field} must be an integer in minor units")
    if not 0 < amount <= MAX_AMOUNT_MINOR:
        raise PaymentError("invalid_amount", f"{field} must be in 1..{MAX_AMOUNT_MINOR}")
    return amount


class PaymentService:
    """In-memory payments whose every mutation is guarded by an idempotency key."""

    def __init__(self, store: IdempotencyStore) -> None:
        self.store = store
        self._payments: dict[str, Payment] = {}
        self._lock = threading.RLock()

    def create(self, payment_id: str, amount_minor: int, currency: str) -> dict:
        if not isinstance(payment_id, str) or not 1 <= len(payment_id) <= 64:
            raise PaymentError("invalid_payment_id", "payment_id must be 1-64 characters")
        amount = _check_amount(amount_minor, "amount_minor")
        if not isinstance(currency, str) or not CURRENCY_RE.match(currency):
            raise PaymentError("invalid_currency", "currency must be 3 uppercase letters")
        with self._lock:
            if payment_id in self._payments:
                raise PaymentError("duplicate_payment", f"payment {payment_id!r} already exists")
            payment = Payment(payment_id, amount, currency)
            self._payments[payment_id] = payment
            return payment.snapshot()

    def get(self, payment_id: str) -> Payment:
        with self._lock:
            payment = self._payments.get(payment_id)
        if payment is None:
            raise PaymentError("payment_not_found", f"payment {payment_id!r} does not exist")
        return payment

    def snapshot(self, payment_id: str) -> dict:
        return self.get(payment_id).snapshot()

    # -- transitions -------------------------------------------------------
    def _apply(self, action: str, payment_id: str, amount: int | None) -> dict:
        payment = self.get(payment_id)
        if action == "authorize":
            if payment.state != "created":
                raise PaymentError("invalid_transition", f"cannot authorize from {payment.state}")
            value = _check_amount(amount or 0)
            if value > payment.amount_minor:
                raise PaymentError("amount_exceeds_payment", "authorization exceeds payment amount")
            payment.authorized_minor = value
            payment.state = "authorized"
        elif action == "capture":
            if payment.state != "authorized":
                raise PaymentError("invalid_transition", f"cannot capture from {payment.state}")
            value = _check_amount(amount or 0)
            if value != payment.authorized_minor:
                raise PaymentError("partial_capture_unsupported", "capture must equal the authorization")
            payment.captured_minor = value
            payment.state = "captured"
        elif action == "void":
            if payment.state not in ("created", "authorized"):
                raise PaymentError("invalid_transition", f"cannot void from {payment.state}")
            if amount is not None:
                raise PaymentError("invalid_amount", "void takes no amount")
            payment.state = "voided"
        elif action == "refund":
            if payment.state not in ("captured", "partially_refunded"):
                raise PaymentError("invalid_transition", f"cannot refund from {payment.state}")
            value = _check_amount(amount or 0)
            remaining = payment.captured_minor - payment.refunded_minor
            if value > remaining:
                raise PaymentError("refund_exceeds_capture", f"only {remaining} minor units remain refundable")
            payment.refunded_minor += value
            payment.state = "refunded" if payment.refunded_minor == payment.captured_minor else "partially_refunded"
        else:
            raise PaymentError("unknown_action", f"unknown action {action!r}")
        payment.version += 1
        return payment.snapshot()

    def execute(
        self,
        action: str,
        payment_id: str,
        idempotency_key: str,
        amount: int | None = None,
        *,
        request_bytes: bytes | None = None,
    ) -> dict:
        """Apply an operation once per idempotency key; replay returns the first result."""
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 200:
            raise PaymentError("invalid_idempotency_key", "idempotency key must be 1-200 characters")
        if request_bytes is None:
            canonical = json.dumps(
                {"action": action, "payment_id": payment_id, "amount": amount},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            request_bytes = canonical
        result = self.store.begin(idempotency_key, fingerprint_body(request_bytes))
        if result.outcome == "conflict":
            raise PaymentError(
                "idempotency_conflict",
                "this Idempotency-Key was already used with a different request body",
            )
        if result.outcome == "in_progress":
            raise PaymentError("idempotency_in_progress", "the original request is still being processed")
        if result.outcome == "replay":
            stored = json.loads(result.response or "{}")
            stored["replayed"] = True
            return stored

        with self._lock:
            try:
                payment = self._apply(action, payment_id, amount)
            except PaymentError:
                self.store.abort(idempotency_key)
                raise
            payload = {"replayed": False, "action": action, "payment": payment}
            self.store.complete(idempotency_key, 200, json.dumps(payload, sort_keys=True))
            return payload
