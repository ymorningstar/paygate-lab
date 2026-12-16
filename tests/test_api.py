import json
import time

import pytest
from fastapi.testclient import TestClient

from paygate_lab.api import create_app
from paygate_lab.signing import sign

SECRET = "test_webhook_secret"


@pytest.fixture()
def client():
    app = create_app(store_path=":memory:", secret=SECRET)
    with TestClient(app) as test_client:
        yield test_client


def post_webhook(
    client,
    payload: dict,
    *,
    secret: str = SECRET,
    timestamp: int | None = None,
    idempotency_header: str | None = None,
):
    body = json.dumps(payload, separators=(",", ":")).encode()
    header = sign(secret, body, timestamp=timestamp or int(time.time()))
    headers = {"X-Paygate-Signature": header}
    if idempotency_header is not None:
        headers["Idempotency-Key"] = idempotency_header
    return client.post("/webhooks/payments", content=body, headers=headers)


def create_payment(client, payment_id="pay_1", amount=5000):
    return client.post("/api/payments", json={
        "payment_id": payment_id, "amount_minor": amount, "currency": "USD",
    })


def authorize_payload(event_id="evt_auth_1", amount=5000):
    return {"event_id": event_id, "kind": "authorize", "payment_id": "pay_1", "amount_minor": amount}


def capture_payload(event_id="evt_cap_1", amount=5000):
    return {"event_id": event_id, "kind": "capture", "payment_id": "pay_1", "amount_minor": amount}


def test_health_and_payment_creation(client):
    assert client.get("/healthz").json()["status"] == "ok"
    created = create_payment(client)
    assert created.status_code == 201
    assert created.json()["state"] == "created"
    assert create_payment(client).status_code == 409
    assert client.get("/api/payments/pay_1").json()["amount_minor"] == 5000
    assert client.get("/api/payments/missing").status_code == 404


def test_currency_and_amount_validation(client):
    assert client.post("/api/payments", json={
        "payment_id": "p", "amount_minor": 100, "currency": "usd",
    }).status_code == 422
    assert client.post("/api/payments", json={
        "payment_id": "p", "amount_minor": 0, "currency": "USD",
    }).status_code == 422


def test_webhook_authorize_and_replay(client):
    create_payment(client)
    payload = authorize_payload()
    first = post_webhook(client, payload)
    assert first.status_code == 200
    assert first.json()["replayed"] is False
    assert first.json()["payment"]["state"] == "authorized"

    # The key comes from the signed event_id, so a replay with no header (or a
    # different one) still lands on the stored result.
    replay = post_webhook(client, payload)
    assert replay.status_code == 200
    assert replay.json()["replayed"] is True
    assert replay.json()["payment"]["version"] == first.json()["payment"]["version"]

    assert post_webhook(client, payload, idempotency_header="event:evt_auth_1").json()["replayed"] is True
    assert client.get("/healthz").json()["keys"] == 1


def test_mismatched_idempotency_header_is_rejected(client):
    create_payment(client)
    response = post_webhook(client, authorize_payload(), idempotency_header="something-else")
    assert response.status_code == 400
    assert response.json()["detail"] == "idempotency_key_mismatch"


def test_webhook_conflict_and_out_of_order(client):
    create_payment(client)
    capture = capture_payload()

    assert post_webhook(client, capture).status_code == 409  # not authorized yet
    assert post_webhook(client, authorize_payload()).status_code == 200
    assert post_webhook(client, capture).status_code == 200
    assert post_webhook(client, authorize_payload()).json()["replayed"] is True

    changed = authorize_payload(amount=4000)
    conflict = post_webhook(client, changed)
    assert conflict.status_code == 409
    assert conflict.json()["detail"] == "idempotency_conflict"


def test_webhook_auth_failures(client):
    create_payment(client)
    payload = authorize_payload()

    bad = post_webhook(client, payload, secret="wrong")
    assert bad.status_code == 401
    assert "bad_signature" in bad.json()["detail"]

    expired = post_webhook(client, payload, timestamp=int(time.time()) - 400)
    assert expired.status_code == 401
    assert "timestamp_expired" in expired.json()["detail"]

    header = sign(SECRET, b"{}", timestamp=int(time.time()))
    resp = client.post("/webhooks/payments", content=b"{}", headers={"X-Paygate-Signature": header})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "unknown_event_kind"


def test_webhook_payload_validation(client):
    create_payment(client)
    assert post_webhook(client, {"event_id": "e1", "kind": "teleport", "payment_id": "pay_1"}).status_code == 400
    assert post_webhook(client, {"event_id": "e2", "kind": "authorize"}).status_code == 400
    assert post_webhook(client, {"kind": "authorize", "payment_id": "pay_1"}).status_code == 400
    assert post_webhook(client, authorize_payload(event_id="e" * 181)).status_code == 400

    body = b"{not json"
    header = sign(SECRET, body, timestamp=int(time.time()))
    resp = client.post("/webhooks/payments", content=body, headers={"X-Paygate-Signature": header})
    assert resp.status_code == 400
    assert resp.json()["detail"] == "invalid_json"


def test_webhook_rejects_oversized_bodies(client):
    body = b"{" + b"x" * 1_000_001
    header = sign(SECRET, body, timestamp=int(time.time()))
    resp = client.post("/webhooks/payments", content=body, headers={"X-Paygate-Signature": header})
    assert resp.status_code == 413


def test_webhook_unknown_payment(client):
    payload = authorize_payload()
    payload["payment_id"] = "ghost"
    assert post_webhook(client, payload).status_code == 404


def test_create_app_requires_a_secret(monkeypatch):
    monkeypatch.delenv("PAYGATE_SECRET", raising=False)
    with pytest.raises(ValueError, match="PAYGATE_SECRET"):
        create_app(store_path=":memory:")


def test_create_app_reads_secret_from_environment(monkeypatch):
    monkeypatch.setenv("PAYGATE_SECRET", SECRET)
    app = create_app(store_path=":memory:")
    with TestClient(app) as env_client:
        assert env_client.get("/healthz").status_code == 200
