import pytest

from paygate_lab.signing import (
    SecretRing,
    compute_signature,
    parse_header,
    sign,
    verify,
)

SECRET = "whsec_lab_primary"
OLD = "whsec_lab_rotating"
BODY = b'{"event":"payment.captured","amount":5000}'
TS = 1_700_000_000


def test_sign_and_verify_roundtrip():
    header = sign(SECRET, BODY, timestamp=TS)
    assert header.startswith(f"t={TS},v1=")
    result = verify(SECRET, header, BODY, now=TS + 10)
    assert result.valid is True
    assert result.reason is None
    assert result.secret_index == 0
    assert result.age_seconds == 10


def test_body_must_match_byte_for_byte():
    header = sign(SECRET, BODY, timestamp=TS)
    assert verify(SECRET, header, BODY + b" ", now=TS).reason == "bad_signature"
    assert verify(SECRET, header, BODY.replace(b"5000", b"500"), now=TS).reason == "bad_signature"


def test_signature_is_deterministic_and_lowercase_hex():
    first = compute_signature(SECRET, TS, BODY)
    second = compute_signature(SECRET, TS, BODY)
    assert first == second
    assert len(first) == 64
    assert first == first.lower()


def test_missing_and_malformed_headers():
    assert verify(SECRET, None, BODY, now=TS).reason == "missing_header"
    assert verify(SECRET, "", BODY, now=TS).reason == "missing_header"
    for header in ("t=abc,v1=deadbeef", f"t={TS}", f"v1={'0' * 64}", f"t={TS},v1={'A' * 64}", "garbage"):
        assert verify(SECRET, header, BODY, now=TS).reason == "malformed_header"


def test_tolerance_boundaries():
    header = sign(SECRET, BODY, timestamp=TS)
    assert verify(SECRET, header, BODY, now=TS + 300).valid is True
    expired = verify(SECRET, header, BODY, now=TS + 301)
    assert expired.valid is False
    assert expired.reason == "timestamp_expired"

    future = sign(SECRET, BODY, timestamp=TS + 61)
    assert verify(SECRET, future, BODY, now=TS).reason == "timestamp_in_future"
    allowed = sign(SECRET, BODY, timestamp=TS + 60)
    assert verify(SECRET, allowed, BODY, now=TS).valid is True


def test_custom_tolerances():
    header = sign(SECRET, BODY, timestamp=TS)
    assert verify(SECRET, header, BODY, now=TS + 10, tolerance_past=5).reason == "timestamp_expired"
    assert verify(SECRET, header, BODY, now=TS + 10, tolerance_past=10).valid is True
    with pytest.raises(ValueError):
        verify(SECRET, header, BODY, tolerance_past=-1)


def test_secret_rotation_reports_matching_index():
    header = sign(OLD, BODY, timestamp=TS)
    result = verify(["whsec_lab_new", OLD], header, BODY, now=TS)
    assert result.valid is True
    assert result.secret_index == 1


def test_empty_and_invalid_secrets():
    assert verify("", sign(SECRET, BODY, timestamp=TS), BODY, now=TS).reason == "empty_secret"
    assert verify([], sign(SECRET, BODY, timestamp=TS), BODY, now=TS).reason == "empty_secret"
    with pytest.raises(ValueError):
        sign("", BODY, timestamp=TS)
    with pytest.raises(TypeError):
        sign(123, BODY, timestamp=TS)
    with pytest.raises(TypeError):
        verify(123, "t=1,v1=" + "0" * 64, BODY)


def test_body_and_timestamp_types():
    with pytest.raises(TypeError):
        sign(SECRET, "not-bytes", timestamp=TS)
    with pytest.raises(TypeError):
        sign(SECRET, BODY, timestamp="1700000000")
    with pytest.raises(ValueError):
        sign(SECRET, BODY, timestamp=-1)
    assert verify(SECRET, sign(SECRET, BODY, timestamp=TS), bytearray(BODY), now=TS).valid is True


def test_large_and_unicode_bodies():
    unicode_body = '{"name":"عميل","note":"زيارة"}\n'.encode()
    header = sign(SECRET, unicode_body, timestamp=TS)
    assert verify(SECRET, header, unicode_body, now=TS).valid is True
    assert verify(SECRET, header, unicode_body.decode().encode(), now=TS).valid is True


def test_parse_header_shape():
    assert parse_header(f"t={TS},v1={'a' * 64}") == (TS, "a" * 64)
    assert parse_header(None) is None
    assert parse_header("t=1,v1=deadbeef") is None


def test_secret_ring_rotation_keeps_old_headers_valid():
    ring = SecretRing(SECRET)
    old_header = ring.sign(BODY, timestamp=TS)
    assert ring.verify(old_header, BODY, now=TS).secret_index == 0

    ring.rotate("whsec_lab_secondary")
    assert ring.active == b"whsec_lab_secondary"
    assert ring.verify(old_header, BODY, now=TS).secret_index == 1

    new_header = ring.sign(BODY, timestamp=TS)
    result = ring.verify(new_header, BODY, now=TS)
    assert result.valid is True
    assert result.secret_index == 0


def test_secret_ring_drops_the_oldest_after_max_previous():
    ring = SecretRing("s1", max_previous=1)
    header_s1 = ring.sign(BODY, timestamp=TS)
    ring.rotate("s2")
    ring.rotate("s3")
    assert ring.previous == [b"s2"]
    assert ring.verify(header_s1, BODY, now=TS).reason == "bad_signature"
    assert ring.rotate("s3") == ring.secrets  # rotating to the active secret is a no-op
    with pytest.raises(ValueError):
        SecretRing("s1", max_previous=-1)
    with pytest.raises(ValueError):
        SecretRing("s1", previous=[""])


def test_verify_result_payload():
    result = verify(SECRET, sign(SECRET, BODY, timestamp=TS), BODY, now=TS)
    payload = result.as_dict()
    assert payload == {
        "valid": True,
        "reason": None,
        "timestamp": TS,
        "secret_index": 0,
        "age_seconds": 0,
    }
