"""FastAPI receiver demonstrating signature + idempotency at the HTTP edge."""

from __future__ import annotations

import json
import os
import re

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, field_validator

from paygate_lab import __version__
from paygate_lab.payments import PaymentError, PaymentService
from paygate_lab.signing import verify
from paygate_lab.store import IdempotencyStore

CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
MAX_BODY_BYTES = 1_000_000


class CreatePaymentRequest(BaseModel):
    payment_id: str = Field(min_length=1, max_length=64)
    amount_minor: int = Field(gt=0, le=10**12)
    currency: str = Field(min_length=3, max_length=3)

    @field_validator("currency")
    @classmethod
    def _uppercase_currency(cls, value: str) -> str:
        if not CURRENCY_RE.match(value):
            raise ValueError("currency must be 3 uppercase letters")
        return value


def create_app(
    *,
    store_path: str = ":memory:",
    secret: str | None = None,
    tolerance_past: int = 300,
    tolerance_future: int = 60,
) -> FastAPI:
    if secret is None:
        secret = os.environ.get("PAYGATE_SECRET")
    if not secret:
        raise ValueError("no webhook secret: pass secret= or set PAYGATE_SECRET")
    store = IdempotencyStore(store_path)
    service = PaymentService(store)
    app = FastAPI(title="paygate-lab", version=__version__)
    app.state.store = store
    app.state.service = service

    @app.get("/healthz")
    def healthz() -> dict:
        return {"status": "ok", "version": __version__, "keys": store.count()}

    @app.post("/api/payments", status_code=201)
    def create_payment(request: CreatePaymentRequest) -> dict:
        try:
            return service.create(request.payment_id, request.amount_minor, request.currency)
        except PaymentError as exc:
            raise HTTPException(status_code=409 if exc.code == "duplicate_payment" else 400, detail=exc.code) from exc

    @app.get("/api/payments/{payment_id}")
    def get_payment(payment_id: str) -> dict:
        try:
            return service.snapshot(payment_id)
        except PaymentError as exc:
            raise HTTPException(status_code=404, detail=exc.code) from exc

    @app.post("/webhooks/payments")
    async def webhook(
        request: Request,
        x_paygate_signature: str | None = Header(default=None),
        idempotency_key: str | None = Header(default=None),
    ) -> dict:
        body = await request.body()
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status_code=413, detail="body_too_large")
        checked = verify(
            secret,
            x_paygate_signature,
            body,
            tolerance_past=tolerance_past,
            tolerance_future=tolerance_future,
        )
        if not checked.valid:
            raise HTTPException(status_code=401, detail=f"signature_{checked.reason}")

        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail="invalid_json") from exc
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="invalid_payload")

        action = payload.get("kind")
        payment_id = payload.get("payment_id")
        amount = payload.get("amount_minor")
        event_id = payload.get("event_id")
        if action not in ("authorize", "capture", "void", "refund"):
            raise HTTPException(status_code=400, detail="unknown_event_kind")
        if not isinstance(payment_id, str) or not payment_id:
            raise HTTPException(status_code=400, detail="invalid_payment_id")
        if not isinstance(event_id, str) or not 1 <= len(event_id) <= 180:
            raise HTTPException(status_code=400, detail="invalid_event_id")

        # The idempotency key comes from the signed payload, never from the
        # header: otherwise an attacker could replay a valid signed event with a
        # fresh Idempotency-Key and cause a second side effect. The header is
        # accepted for gateway compatibility but carries no authority.
        derived_key = f"event:{event_id}"
        if idempotency_key is not None and idempotency_key != derived_key:
            raise HTTPException(status_code=400, detail="idempotency_key_mismatch")

        try:
            return service.execute(
                action,
                payment_id,
                derived_key,
                amount,
                request_bytes=body,
            )
        except PaymentError as exc:
            status = 409 if exc.code in ("idempotency_conflict", "idempotency_in_progress", "invalid_transition") else 404
            raise HTTPException(status_code=status, detail=exc.code) from exc

    return app
