from concurrent.futures import ThreadPoolExecutor

import pytest

from paygate_lab.store import IdempotencyStore, fingerprint_body

FP = fingerprint_body(b"body")
OTHER_FP = fingerprint_body(b"other")


def test_new_in_progress_complete_replay():
    with IdempotencyStore() as store:
        assert store.begin("k1", FP).outcome == "new"
        assert store.begin("k1", FP).outcome == "in_progress"
        assert store.get("k1").state == "in_progress"
        store.complete("k1", 200, '{"ok":true}')
        replay = store.begin("k1", FP)
        assert replay.outcome == "replay"
        assert replay.status_code == 200
        assert replay.response == '{"ok":true}'
        assert store.count() == 1
        assert store.count("completed") == 1


def test_different_fingerprint_is_a_conflict():
    with IdempotencyStore() as store:
        assert store.begin("k1", FP).outcome == "new"
        assert store.begin("k1", OTHER_FP).outcome == "conflict"
        store.complete("k1", 200, "ok")
        assert store.begin("k1", OTHER_FP).outcome == "conflict"


def test_aborted_keys_can_be_retried():
    with IdempotencyStore() as store:
        store.begin("k1", FP)
        store.abort("k1")
        assert store.get("k1").state == "aborted"
        assert store.begin("k1", FP).outcome == "new"


def test_stale_in_progress_is_reclaimed_after_ttl():
    now = [1000]
    with IdempotencyStore(ttl_seconds=10, clock=lambda: now[0]) as store:
        assert store.begin("k1", FP).outcome == "new"
        now[0] = 1005
        assert store.begin("k1", FP).outcome == "in_progress"
        now[0] = 1011
        assert store.begin("k1", FP).outcome == "new"


def test_complete_and_abort_require_in_progress():
    with IdempotencyStore() as store:
        with pytest.raises(LookupError):
            store.complete("missing", 200, "ok")
        with pytest.raises(LookupError):
            store.abort("missing")
        store.begin("k1", FP)
        store.complete("k1", 200, "ok")
        with pytest.raises(LookupError):
            store.complete("k1", 200, "again")


def test_validation():
    with IdempotencyStore() as store:
        with pytest.raises(TypeError):
            store.begin(1, FP)
        with pytest.raises(ValueError):
            store.begin("", FP)
        with pytest.raises(ValueError):
            store.begin("x" * 201, FP)
        with pytest.raises(ValueError):
            store.begin("bad\x00key", FP)
        with pytest.raises(ValueError):
            store.begin("k", "not-a-fingerprint")
        store.begin("k", FP)
        with pytest.raises(ValueError):
            store.complete("k", 99, "ok")
        with pytest.raises(ValueError):
            store.complete("k", 200, "x" * 1_000_001)


def test_file_backed_store_persists_after_reopen(tmp_path):
    path = tmp_path / "idempotency.sqlite3"
    with IdempotencyStore(path) as store:
        store.begin("k1", FP)
        store.complete("k1", 201, '{"id":1}')
    with IdempotencyStore(path) as reopened:
        assert reopened.begin("k1", FP).outcome == "replay"
        assert reopened.get("k1").status_code == 201


def test_concurrent_begin_has_exactly_one_winner():
    with IdempotencyStore() as store:
        def attempt(_):
            return store.begin("race-key", FP).outcome

        with ThreadPoolExecutor(max_workers=16) as pool:
            outcomes = list(pool.map(attempt, range(32)))
        assert outcomes.count("new") == 1
        assert outcomes.count("in_progress") == 31


def test_concurrent_conflicting_fingerprints():
    with IdempotencyStore() as store:
        def attempt(index):
            fingerprint = FP if index % 2 == 0 else OTHER_FP
            return store.begin("race-key", fingerprint).outcome

        with ThreadPoolExecutor(max_workers=12) as pool:
            outcomes = list(pool.map(attempt, range(24)))
        assert outcomes.count("new") == 1
        assert outcomes.count("conflict") >= 1
        assert outcomes.count("conflict") + outcomes.count("in_progress") == 23
