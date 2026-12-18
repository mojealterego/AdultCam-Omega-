from concurrent.futures import ThreadPoolExecutor

import pytest

from adultcam.database import Database
from adultcam.playback_revocations import PlaybackRevocationStore
from adultcam.playback_tokens import (
    PlaybackKeyRing,
    PlaybackTokenError,
    issue_playback_token,
    verify_playback_token,
)


@pytest.fixture
def revocation_store(tmp_path):
    return PlaybackRevocationStore(Database(str(tmp_path / "revocations.sqlite")))


def test_revocation_is_durable_and_denies_an_otherwise_valid_grant(tmp_path):
    database = Database(str(tmp_path / "playback.sqlite"))
    store = PlaybackRevocationStore(database)
    keyring = PlaybackKeyRing({"k1": b"s" * 32}, "k1")
    token = issue_playback_token(
        keyring, subject="viewer-1", asset_id="asset-1", session_id=4,
        ttl_seconds=120, now=1000,
    )
    grant = verify_playback_token(
        token, keyring, expected_asset_id="asset-1", expected_session_id=4, now=1001
    )
    assert store.revoke(grant.token_id, expires_at=grant.expires_at, reason_code="LEAK_REPORTED", now=1002)
    assert not store.revoke(grant.token_id, expires_at=grant.expires_at, reason_code="LEAK_REPORTED", now=1002)

    with pytest.raises(PlaybackTokenError, match="has been revoked"):
        verify_playback_token(
            token, keyring, expected_asset_id="asset-1", expected_session_id=4,
            now=1003, revocation_check=lambda token_id, current: store.is_revoked(token_id, current),
        )

    restarted_store = PlaybackRevocationStore(Database(str(tmp_path / "playback.sqlite")))
    assert restarted_store.is_revoked(grant.token_id, 1003)


def test_expired_revocation_is_ignored_then_purged(revocation_store):
    token_id = "A" * 24
    assert revocation_store.revoke(token_id, expires_at=1100, now=1000)
    assert revocation_store.is_revoked(token_id, 1099)
    assert not revocation_store.is_revoked(token_id, 1100)
    assert revocation_store.purge_expired(now=1100) == 1
    assert not revocation_store.is_revoked(token_id, 1100)
    assert revocation_store.purge_expired(now=1101) == 0


def test_revocation_callback_failure_blocks_playback(keyring=None):
    ring = PlaybackKeyRing({"k1": b"s" * 32}, "k1")
    token = issue_playback_token(ring, subject="viewer-1", asset_id="asset-1", session_id=4, now=1000)

    def unavailable(token_id, current):
        raise OSError("database unavailable")

    with pytest.raises(PlaybackTokenError, match="revocation state unavailable"):
        verify_playback_token(
            token, ring, expected_asset_id="asset-1", now=1001, revocation_check=unavailable
        )


def test_revocation_callback_must_return_a_boolean():
    ring = PlaybackKeyRing({"k1": b"s" * 32}, "k1")
    token = issue_playback_token(ring, subject="viewer-1", asset_id="asset-1", session_id=4, now=1000)
    with pytest.raises(PlaybackTokenError, match="revocation state invalid"):
        verify_playback_token(
            token, ring, expected_asset_id="asset-1", now=1001, revocation_check=lambda token_id, current: None
        )


def test_concurrent_revoke_is_idempotent(revocation_store):
    token_id = "B" * 24
    def revoke():
        return revocation_store.revoke(token_id, expires_at=2000, now=1000)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: revoke(), range(8)))
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert revocation_store.is_revoked(token_id, 1001)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"token_id": "short", "expires_at": 2000, "now": 1000},
        {"token_id": "C" * 24, "expires_at": 1000, "now": 1000},
        {"token_id": "C" * 24, "expires_at": 2000, "now": 1000, "reason_code": "bad value"},
    ],
)
def test_invalid_revocation_input_is_rejected(revocation_store, kwargs):
    with pytest.raises(ValueError):
        token_id = kwargs.pop("token_id")
        revocation_store.revoke(token_id, **kwargs)
