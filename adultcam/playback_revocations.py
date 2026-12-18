"""SQLite-backed revocation store for short-lived playback grants.

The store persists only random token identifiers and bounded reason codes.
It never stores bearer tokens, viewer subjects, media URLs or signing keys.
"""
from __future__ import annotations

import re
import time
from typing import Final

from .database import Database, utc_now


_TOKEN_ID_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_REASON_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[A-Z0-9_]{1,48}$")


class PlaybackRevocationStore:
    """Durable, idempotent revocation repository backed by AdultCam SQLite."""

    def __init__(self, database: Database) -> None:
        if not isinstance(database, Database):
            raise TypeError("PlaybackRevocationStore requires a Database instance.")
        self._database = database

    def revoke(
        self,
        token_id: str,
        *,
        expires_at: int,
        reason_code: str = "SECURITY_INCIDENT",
        now: int | None = None,
    ) -> bool:
        """Revoke one grant until its expiry. Repeating the operation is harmless."""
        _validate_token_id(token_id)
        current = _epoch(now)
        if type(expires_at) is not int or expires_at <= current:
            raise ValueError("Revocation expiry must be in the future.")
        if not isinstance(reason_code, str) or not _REASON_PATTERN.fullmatch(reason_code):
            raise ValueError("Invalid playback revocation reason code.")

        with self._database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                "INSERT INTO playback_token_revocations(token_id, revoked_at, expires_at, reason_code) "
                "VALUES(?,?,?,?) ON CONFLICT(token_id) DO NOTHING",
                (token_id, current, expires_at, reason_code),
            )
            inserted = cursor.rowcount == 1
            if inserted:
                self._database.event(
                    connection,
                    "PLAYBACK_TOKEN_REVOKED",
                    token_id,
                    {"reason_code": reason_code, "expires_at": expires_at},
                    token_id,
                )
            return inserted

    def is_revoked(self, token_id: str, now: int) -> bool:
        """Return false for expired records; caller should periodically purge them."""
        _validate_token_id(token_id)
        current = _epoch(now)
        with self._database.connect() as connection:
            row = connection.execute(
                "SELECT expires_at FROM playback_token_revocations WHERE token_id=?",
                (token_id,),
            ).fetchone()
            return bool(row is not None and row["expires_at"] > current)

    def purge_expired(self, *, now: int | None = None) -> int:
        """Delete expired revocation tombstones and return the deleted row count."""
        current = _epoch(now)
        with self._database.connect() as connection:
            cursor = connection.execute(
                "DELETE FROM playback_token_revocations WHERE expires_at<=?",
                (current,),
            )
            return cursor.rowcount


def _validate_token_id(token_id: object) -> None:
    if not isinstance(token_id, str) or not _TOKEN_ID_PATTERN.fullmatch(token_id):
        raise ValueError("Invalid playback token identifier.")


def _epoch(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if type(result) is not int or result <= 0 or result > 9_999_999_999:
        raise ValueError("Invalid playback revocation timestamp.")
    return result
