import base64

import pytest

from adultcam.playback_tokens import (
    PlaybackKeyRing,
    PlaybackTokenError,
    issue_playback_token,
    verify_playback_token,
)


@pytest.fixture
def keyring():
    return PlaybackKeyRing({"k1": b"a" * 32, "k0": b"b" * 32}, "k1")


def test_issues_and_verifies_a_short_lived_asset_and_session_bound_grant(keyring):
    token = issue_playback_token(
        keyring, subject="viewer-17", asset_id="asset_42", session_id=9,
        ttl_seconds=120, now=1_800_000_000,
    )
    grant = verify_playback_token(
        token, keyring, expected_asset_id="asset_42", expected_session_id=9,
        now=1_800_000_030,
    )
    assert grant.subject == "viewer-17"
    assert grant.asset_id == "asset_42"
    assert grant.session_id == 9
    assert grant.expires_at == 1_800_000_120
    assert grant.key_id == "k1"
    assert grant.scope == ("hls:read",)


def test_expired_token_is_rejected(keyring):
    token = issue_playback_token(keyring, subject="u1", asset_id="a1", session_id=1, now=1000)
    with pytest.raises(PlaybackTokenError, match="not currently valid"):
        verify_playback_token(token, keyring, expected_asset_id="a1", now=1300)


def test_wrong_asset_and_session_are_rejected(keyring):
    token = issue_playback_token(keyring, subject="u1", asset_id="a1", session_id=1, now=1000)
    with pytest.raises(PlaybackTokenError, match="asset"):
        verify_playback_token(token, keyring, expected_asset_id="a2", now=1001)
    with pytest.raises(PlaybackTokenError, match="session"):
        verify_playback_token(token, keyring, expected_asset_id="a1", expected_session_id=2, now=1001)


def test_tampering_and_unknown_key_id_are_rejected(keyring):
    token = issue_playback_token(keyring, subject="u1", asset_id="a1", session_id=1, now=1000)
    original_parts = token.split(".")
    tampered_parts = original_parts.copy()
    tampered_parts[1] = tampered_parts[1][:-1] + ("A" if tampered_parts[1][-1] != "A" else "B")
    with pytest.raises(PlaybackTokenError):
        verify_playback_token(".".join(tampered_parts), keyring, expected_asset_id="a1", now=1001)

    header = b'{"alg":"HS256","kid":"missing","typ":"AC-PLAYBACK"}'
    encoded = base64.urlsafe_b64encode(header).rstrip(b"=").decode()
    with pytest.raises(PlaybackTokenError, match="Unknown playback signing key"):
        verify_playback_token(f"{encoded}.{original_parts[1]}.{original_parts[2]}", keyring, expected_asset_id="a1", now=1001)


def test_key_rotation_keeps_old_key_until_expiry_then_revokes_it():
    old_ring = PlaybackKeyRing({"old": b"o" * 32}, "old")
    old_token = issue_playback_token(old_ring, subject="u1", asset_id="a1", session_id=1, now=1000)
    rotated_ring = PlaybackKeyRing({"old": b"o" * 32, "new": b"n" * 32}, "new")
    assert verify_playback_token(old_token, rotated_ring, expected_asset_id="a1", now=1001).key_id == "old"
    retired_ring = PlaybackKeyRing({"new": b"n" * 32}, "new")
    with pytest.raises(PlaybackTokenError, match="Unknown playback signing key"):
        verify_playback_token(old_token, retired_ring, expected_asset_id="a1", now=1001)


def test_invalid_keyring_inputs_are_rejected():
    with pytest.raises(ValueError):
        PlaybackKeyRing({}, "k1")
    with pytest.raises(ValueError):
        PlaybackKeyRing({"k1": b"short"}, "k1")
    with pytest.raises(ValueError):
        PlaybackKeyRing({"k1": b"a" * 32}, "missing")


def test_invalid_issue_parameters_are_rejected(keyring):
    with pytest.raises(ValueError):
        issue_playback_token(keyring, subject=" ", asset_id="a1", session_id=1, now=100)
    with pytest.raises(ValueError):
        issue_playback_token(keyring, subject="u", asset_id="../private", session_id=1, now=100)
    with pytest.raises(ValueError):
        issue_playback_token(keyring, subject="u", asset_id="a1", session_id=True, now=100)
    with pytest.raises(ValueError):
        issue_playback_token(keyring, subject="u", asset_id="a1", session_id=1, ttl_seconds=901, now=100)


def test_noncanonical_oversized_and_non_ascii_tokens_are_rejected(keyring):
    with pytest.raises(PlaybackTokenError):
        verify_playback_token("x" * 5000, keyring, expected_asset_id="a1", now=100)
    with pytest.raises(PlaybackTokenError):
        verify_playback_token("a.b.c.extra", keyring, expected_asset_id="a1", now=100)
    with pytest.raises(PlaybackTokenError):
        verify_playback_token("abc.ą.abc", keyring, expected_asset_id="a1", now=100)


def test_jti_accepts_base64url_leading_underscore_and_hyphen(keyring, monkeypatch):
    from adultcam import playback_tokens

    for jti in ("_" + "A" * 23, "-" + "B" * 23):
        monkeypatch.setattr(playback_tokens.secrets, "token_urlsafe", lambda size, jti=jti: jti)
        token = issue_playback_token(keyring, subject="u1", asset_id="a1", session_id=1, now=1000)
        grant = verify_playback_token(token, keyring, expected_asset_id="a1", now=1001)
        assert grant.token_id == jti
