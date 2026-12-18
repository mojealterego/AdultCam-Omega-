"""Short-lived, audience-bound playback grants for an owned media gateway.

This module issues authorization tokens only. It doesn't serve media, expose
keys, implement DRM, or prove that copying is impossible.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping


MAX_TOKEN_TTL_SECONDS = 900
DEFAULT_TOKEN_TTL_SECONDS = 300
MAX_TOKEN_BYTES = 4096
_ISSUER = "adultcam"
_AUDIENCE = "adultcam-playback"
_SCOPE = "hls:read"
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_JTI_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_KID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_B64_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")


class PlaybackTokenError(ValueError):
    """Invalid, expired, or unauthorized playback grant."""


@dataclass(frozen=True, slots=True)
class PlaybackKeyRing:
    keys: Mapping[str, bytes]
    active_kid: str

    def __post_init__(self) -> None:
        if not isinstance(self.keys, Mapping) or not self.keys:
            raise ValueError("At least one playback signing key is required.")
        normalized: dict[str, bytes] = {}
        for kid, secret in self.keys.items():
            if not isinstance(kid, str) or not _KID_PATTERN.fullmatch(kid):
                raise ValueError("Invalid playback key identifier.")
            if not isinstance(secret, bytes) or len(secret) < 32:
                raise ValueError("Playback signing keys must contain at least 32 bytes.")
            normalized[kid] = bytes(secret)
        if not isinstance(self.active_kid, str) or self.active_kid not in normalized:
            raise ValueError("Active playback key is missing from key ring.")
        object.__setattr__(self, "keys", MappingProxyType(normalized))


@dataclass(frozen=True, slots=True)
class PlaybackGrant:
    subject: str
    asset_id: str
    session_id: int
    issued_at: int
    expires_at: int
    token_id: str
    key_id: str
    scope: tuple[str, ...]


def issue_playback_token(
    keyring: PlaybackKeyRing,
    *,
    subject: str,
    asset_id: str,
    session_id: int,
    ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS,
    now: int | float | None = None,
) -> str:
    """Issue a bearer grant. Callers must send it in Authorization, not URL."""
    _validate_identifier(asset_id, "asset_id")
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 160:
        raise ValueError("Invalid playback subject.")
    if type(session_id) is not int or session_id <= 0:
        raise ValueError("Invalid playback session id.")
    if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= MAX_TOKEN_TTL_SECONDS:
        raise ValueError("Playback token TTL must be between 1 and 900 seconds.")
    issued_at = _now_seconds(now)
    expires_at = issued_at + ttl_seconds

    header = {"alg": "HS256", "typ": "AC-PLAYBACK", "kid": keyring.active_kid}
    claims = {
        "iss": _ISSUER,
        "aud": _AUDIENCE,
        "sub": subject.strip(),
        "asset": asset_id,
        "sid": session_id,
        "iat": issued_at,
        "exp": expires_at,
        "jti": secrets.token_urlsafe(18),
        "scope": [_SCOPE],
    }
    encoded_header = _b64url_encode(_canonical_json(header))
    encoded_claims = _b64url_encode(_canonical_json(claims))
    signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
    signature = hmac.new(keyring.keys[keyring.active_kid], signing_input, hashlib.sha256).digest()
    return f"{encoded_header}.{encoded_claims}.{_b64url_encode(signature)}"


def verify_playback_token(
    token: str,
    keyring: PlaybackKeyRing,
    *,
    expected_asset_id: str,
    expected_session_id: int | None = None,
    now: int | float | None = None,
    revocation_check: Callable[[str, int], bool] | None = None,
) -> PlaybackGrant:
    """Verify signature, audience, asset binding, lifetime and supported scope."""
    _validate_identifier(expected_asset_id, "expected_asset_id")
    if expected_session_id is not None and (type(expected_session_id) is not int or expected_session_id <= 0):
        raise ValueError("Invalid expected playback session id.")
    if not isinstance(token, str):
        raise PlaybackTokenError("Invalid playback token.")
    try:
        token_bytes = token.encode("ascii")
    except UnicodeEncodeError as exc:
        raise PlaybackTokenError("Invalid playback token encoding.") from exc
    if not token_bytes or len(token_bytes) > MAX_TOKEN_BYTES:
        raise PlaybackTokenError("Invalid playback token size.")

    parts = token.split(".")
    if len(parts) != 3:
        raise PlaybackTokenError("Malformed playback token.")
    encoded_header, encoded_claims, encoded_signature = parts
    try:
        header = _strict_json_object(_b64url_decode(encoded_header))
        claims = _strict_json_object(_b64url_decode(encoded_claims))
        signature = _b64url_decode(encoded_signature)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlaybackTokenError("Malformed playback token.") from exc

    if set(header) != {"alg", "typ", "kid"} or header.get("alg") != "HS256" or header.get("typ") != "AC-PLAYBACK":
        raise PlaybackTokenError("Unsupported playback token header.")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in keyring.keys:
        raise PlaybackTokenError("Unknown playback signing key.")
    signing_input = f"{encoded_header}.{encoded_claims}".encode("ascii")
    expected_signature = hmac.new(keyring.keys[kid], signing_input, hashlib.sha256).digest()
    if len(signature) != hashlib.sha256().digest_size or not hmac.compare_digest(signature, expected_signature):
        raise PlaybackTokenError("Invalid playback token signature.")

    required_claims = {"iss", "aud", "sub", "asset", "sid", "iat", "exp", "jti", "scope"}
    if set(claims) != required_claims:
        raise PlaybackTokenError("Invalid playback token claims.")
    if claims.get("iss") != _ISSUER or claims.get("aud") != _AUDIENCE:
        raise PlaybackTokenError("Playback token audience mismatch.")
    if not isinstance(claims.get("sub"), str) or not claims["sub"].strip() or len(claims["sub"]) > 160:
        raise PlaybackTokenError("Invalid playback subject.")
    try:
        _validate_identifier(claims.get("asset"), "asset")
        if not isinstance(claims.get("jti"), str) or not _JTI_PATTERN.fullmatch(claims["jti"]):
            raise ValueError("Invalid jti.")
    except ValueError as exc:
        raise PlaybackTokenError("Invalid playback token identifier.") from exc
    if type(claims.get("sid")) is not int or claims["sid"] <= 0:
        raise PlaybackTokenError("Invalid playback session id.")
    if type(claims.get("iat")) is not int or type(claims.get("exp")) is not int:
        raise PlaybackTokenError("Invalid playback token timestamps.")
    if claims.get("scope") != [_SCOPE]:
        raise PlaybackTokenError("Unsupported playback scope.")

    current = _now_seconds(now)
    issued_at, expires_at = claims["iat"], claims["exp"]
    if issued_at > current + 30 or expires_at <= current:
        raise PlaybackTokenError("Playback token is not currently valid.")
    if not 1 <= expires_at - issued_at <= MAX_TOKEN_TTL_SECONDS:
        raise PlaybackTokenError("Playback token lifetime exceeds policy.")
    if claims["asset"] != expected_asset_id:
        raise PlaybackTokenError("Playback token is not valid for this asset.")
    if expected_session_id is not None and claims["sid"] != expected_session_id:
        raise PlaybackTokenError("Playback token is not valid for this session.")
    if revocation_check is not None:
        try:
            revoked = revocation_check(claims["jti"], current)
        except Exception as exc:
            raise PlaybackTokenError("Playback token revocation state unavailable.") from exc
        if type(revoked) is not bool:
            raise PlaybackTokenError("Playback token revocation state invalid.")
        if revoked:
            raise PlaybackTokenError("Playback token has been revoked.")

    return PlaybackGrant(
        subject=claims["sub"],
        asset_id=claims["asset"],
        session_id=claims["sid"],
        issued_at=issued_at,
        expires_at=expires_at,
        token_id=claims["jti"],
        key_id=kid,
        scope=tuple(claims["scope"]),
    )


def _validate_identifier(value: object, field: str) -> None:
    if not isinstance(value, str) or not _ID_PATTERN.fullmatch(value):
        raise ValueError(f"Invalid {field}.")


def _now_seconds(value: int | float | None) -> int:
    result = time.time() if value is None else value
    if isinstance(result, bool) or not isinstance(result, (int, float)) or not math.isfinite(result):
        raise ValueError("Invalid current time.")
    if result < 0 or result > 9_999_999_999:
        raise ValueError("Current time is outside the supported range.")
    return int(result)


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not _B64_PATTERN.fullmatch(value) or len(value) > MAX_TOKEN_BYTES:
        raise ValueError("Invalid base64url value.")
    padded = value + "=" * (-len(value) % 4)
    decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    if _b64url_encode(decoded) != value:
        raise ValueError("Non-canonical base64url value.")
    return decoded


def _strict_json_object(value: bytes) -> dict:
    def no_duplicate_keys(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key.")
            result[key] = item
        return result

    decoded = json.loads(value.decode("utf-8"), object_pairs_hook=no_duplicate_keys)
    if not isinstance(decoded, dict):
        raise ValueError("JSON object required.")
    return decoded
