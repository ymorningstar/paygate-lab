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


def post_webhook(client, payload: dict, key: str, *, secret: str = SECRET, timestamp: int | None = None):
    body = json.dumps(payload, separators=(",", ":")).encode()
    header = sign(secret, body, timestamp=timestamp or int(time.time()))
    return client.post(
        "/webhooks/payments",
        content=body,
        headers={"X-Paygate-Signature": header, "Idempotency-Key": key},
    )


def create_payment(client, payment_id="pay_1", amount=5000):
    return client.post("/api/payments", json={
        "payment_id": payment_id, "amount_minor": amount, "currency": "USD",
    })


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
    payload = {"kind": "authorize", "payment_id": "pay_1", "amount_minor": 5000}
    first = post_webhook(client, payload, "key-1")
    assert first.status_code == 200
    assert first.json()["replayed"] is False
    assert first.json()["payment"]["state"] == "authorized"

    replay = post_webhook(client, payload, "key-1")
    assert replay.status_code == 200
    assert replay.json()["replayed"] is True
    assert replay.json()["payment"]["version"] == first.json()["payment"]["version"]

    assert client.get("/healthz").json()["keys"] == 1


def test_webhook_conflict_and_out_of_order(client):
    create_payment(client)
    authorize = {"kind": "authorize", "payment_id": "pay_1", "amount_minor": 5000}
    capture = {"kind": "capture", "payment_id": "pay_1", "amount_minor": 5000}

    assert post_webhook(client, capture, "key-capture").status_code == 409  # not authorized yet
    assert post_webhook(client, authorize, "key-auth").status_code == 200
    assert post_webhook(client, capture, "key-capture").status_code == 200
    assert post_webhook(client, authorize, "key-auth").json()["replayed"] is True

    changed = {"kind": "authorize", "payment_id": "pay_1", "amount_minor": 4000}
    assert post_webhook(client, changed, "key-auth").status_code == 409


def test_webhook_auth_failures(client):
    create_payment(client)
    payload = {"kind": "authorize", "payment_id": "pay_1", "amount_minor": 5000}

    bad = post_webhook(client, payload, "key-1", secret="wrong")
    assert bad.status_code == 401
    assert "bad_signature" in bad.json()["detail"]

    header = sign(SECRET, b"{}", timestamp=int(time.time()))
    resp = client.post("/webhooks/payments", content=b"{}", headers={
        "X-Paygate-Signature": header,
    })
    assert resp.status_code == 400
    assert resp.json()["detail"] == "missing_idempotency_key"

    assert post_webhook(client, payload, "key-2", timestamp=int(time.time()) - 400).status_code == 401


def test_webhook_payload_validation(client):
    create_payment(client)
    assert post_webhook(client, {"kind": "teleport", "payment_id": "pay_1"}, "k1").status_code == 400
    assert post_webhook(client, {"kind": "authorize"}, "k2").status_code == 400

    body = b"{not json"
    header = sign(SECRET, body, timestamp=int(time.time()))
    resp = client.post("/webhooks/payments", content=body, headers={
        "X-Paygate-Signature": header, "Idempotency-Key": "k3",
    })
    assert resp.status_code == 400
    assert resp.json()["detail"] == "invalid_json"


def test_webhook_unknown_payment(client):
    payload = {"kind": "authorize", "payment_id": "ghost", "amount_minor": 100}
    assert post_webhook(client, payload, "k1").status_code == 404
