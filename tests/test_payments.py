import pytest

from paygate_lab.payments import PaymentError, PaymentService
from paygate_lab.store import IdempotencyStore


@pytest.fixture()
def service():
    with IdempotencyStore() as store:
        yield PaymentService(store)


def test_create_validation(service):
    assert service.create("pay_1", 5000, "USD")["state"] == "created"
    with pytest.raises(PaymentError) as exc:
        service.create("pay_1", 5000, "USD")
    assert exc.value.code == "duplicate_payment"
    for bad_amount in (0, -1, 1.5, True):
        with pytest.raises(PaymentError) as exc:
            service.create("pay_x", bad_amount, "USD")
        assert exc.value.code == "invalid_amount"
    for bad_currency in ("usd", "US", "US1", "USDD"):
        with pytest.raises(PaymentError) as exc:
            service.create("pay_y", 100, bad_currency)
        assert exc.value.code == "invalid_currency"
    with pytest.raises(PaymentError):
        service.create("", 100, "USD")
    with pytest.raises(PaymentError):
        service.create("p" * 65, 100, "USD")


def test_full_lifecycle_and_idempotent_replays(service):
    service.create("pay_1", 5000, "USD")
    authorized = service.execute("authorize", "pay_1", "key-auth", 5000)
    assert authorized["payment"]["state"] == "authorized"
    assert authorized["replayed"] is False

    replay = service.execute("authorize", "pay_1", "key-auth", 5000)
    assert replay["replayed"] is True
    assert replay["payment"]["version"] == authorized["payment"]["version"]

    captured = service.execute("capture", "pay_1", "key-capture", 5000)
    assert captured["payment"]["state"] == "captured"

    partial = service.execute("refund", "pay_1", "key-refund-1", 2000)
    assert partial["payment"]["state"] == "partially_refunded"
    assert partial["payment"]["refunded_minor"] == 2000

    rest = service.execute("refund", "pay_1", "key-refund-2", 3000)
    assert rest["payment"]["state"] == "refunded"
    assert rest["payment"]["refunded_minor"] == 5000


def test_same_key_different_body_conflicts(service):
    service.create("pay_1", 5000, "USD")
    service.execute("authorize", "pay_1", "key-1", 5000)
    with pytest.raises(PaymentError) as exc:
        service.execute("authorize", "pay_1", "key-1", 4000)
    assert exc.value.code == "idempotency_conflict"


def test_failed_operation_aborts_the_key_and_allows_retry(service):
    service.create("pay_1", 5000, "USD")
    with pytest.raises(PaymentError) as exc:
        service.execute("capture", "pay_1", "key-cap", 5000)
    assert exc.value.code == "invalid_transition"
    service.execute("authorize", "pay_1", "key-auth", 5000)
    # The identical request may be retried after the failure aborted its key.
    fixed = service.execute("capture", "pay_1", "key-cap", 5000)
    assert fixed["payment"]["state"] == "captured"
    assert fixed["replayed"] is False


def test_invalid_transitions(service):
    service.create("pay_1", 5000, "USD")
    with pytest.raises(PaymentError) as exc:
        service.execute("capture", "pay_1", "k1", 5000)
    assert exc.value.code == "invalid_transition"

    service.execute("authorize", "pay_1", "k2", 5000)
    service.execute("void", "pay_1", "k3")
    with pytest.raises(PaymentError) as exc:
        service.execute("capture", "pay_1", "k4", 5000)
    assert exc.value.code == "invalid_transition"


def test_refund_bounds(service):
    service.create("pay_1", 5000, "USD")
    service.execute("authorize", "pay_1", "k1", 5000)
    service.execute("capture", "pay_1", "k2", 5000)
    with pytest.raises(PaymentError) as exc:
        service.execute("refund", "pay_1", "k3", 5001)
    assert exc.value.code == "refund_exceeds_capture"
    service.execute("refund", "pay_1", "k4", 5000)
    with pytest.raises(PaymentError) as exc:
        service.execute("refund", "pay_1", "k5", 1)
    assert exc.value.code == "invalid_transition"


def test_void_rules(service):
    service.create("pay_1", 5000, "USD")
    with pytest.raises(PaymentError) as exc:
        service.execute("void", "pay_1", "k1", 100)
    assert exc.value.code == "invalid_amount"
    voided = service.execute("void", "pay_1", "k2")
    assert voided["payment"]["state"] == "voided"
    with pytest.raises(PaymentError):
        service.execute("authorize", "pay_1", "k3", 5000)


def test_authorization_cannot_exceed_payment(service):
    service.create("pay_1", 5000, "USD")
    with pytest.raises(PaymentError) as exc:
        service.execute("authorize", "pay_1", "k1", 5001)
    assert exc.value.code == "amount_exceeds_payment"


def test_unknown_action_and_missing_payment(service):
    service.create("pay_1", 5000, "USD")
    with pytest.raises(PaymentError) as exc:
        service.execute("teleport", "pay_1", "k1")
    assert exc.value.code == "unknown_action"
    with pytest.raises(PaymentError) as exc:
        service.execute("authorize", "missing", "k2", 100)
    assert exc.value.code == "payment_not_found"


def test_idempotency_key_validation(service):
    service.create("pay_1", 5000, "USD")
    for key in ("", "k" * 201):
        with pytest.raises(PaymentError) as exc:
            service.execute("authorize", "pay_1", key, 5000)
        assert exc.value.code == "invalid_idempotency_key"


def test_raw_request_bytes_drive_the_fingerprint(service):
    service.create("pay_1", 5000, "USD")
    first = service.execute("authorize", "pay_1", "k", 5000, request_bytes=b'{"a":1}')
    assert first["replayed"] is False
    with pytest.raises(PaymentError) as exc:
        service.execute("authorize", "pay_1", "k", 5000, request_bytes=b'{"a": 1}')
    assert exc.value.code == "idempotency_conflict"
