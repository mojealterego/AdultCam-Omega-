"""Static, fail-closed inventory of provider capabilities.

A documented API or ingest protocol is not an implemented adapter and does
not imply that a platform accepts a particular content category.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True, slots=True)
class Provider:
    slug: str
    label: str
    available_adapter: str
    capability_state: str
    ingest_protocols: tuple[str, ...]
    official_api: str | None
    official_docs: str | None
    content_policy: str
    adult_explicit_allowed: bool | None
    broadcast_adapter_implemented: bool = False


PROVIDERS: Final[tuple[Provider, ...]] = (
    Provider(
        slug="chaturbate",
        label="Chaturbate",
        available_adapter="READ_ONLY_OWNER_STATS_ADAPTER_OPTIONAL",
        capability_state="READ_ONLY_STATS_ONLY_NOT_LIVE_VERIFIED",
        ingest_protocols=(),
        official_api="Owner statistics API only in this application",
        official_docs=None,
        content_policy="CURRENT_BROADCAST_TERMS_REQUIRE_MANUAL_REVIEW",
        adult_explicit_allowed=None,
    ),
    Provider(
        slug="twitch",
        label="Twitch",
        available_adapter="READ_ONLY_HELIX_ADAPTER_UNCONNECTED",
        capability_state="OFFICIAL_STREAM_KEY_API_DOCUMENTED_ADAPTER_NOT_IMPLEMENTED",
        ingest_protocols=("RTMP",),
        official_api="Twitch Helix Get Stream Key (user token scope channel:read:stream_key)",
        official_docs="https://dev.twitch.tv/docs/api/reference/streams/",
        content_policy="PORNOGRAPHIC_CONTENT_PROHIBITED",
        adult_explicit_allowed=False,
    ),
    Provider(
        slug="showup",
        label="ShowUp",
        available_adapter="MANUAL_ONLY_NEEDS_CURRENT_TERMS_REVIEW",
        capability_state="MANUAL_ONLY",
        ingest_protocols=(),
        official_api=None,
        official_docs=None,
        content_policy="CURRENT_BROADCAST_TERMS_NOT_VERIFIED",
        adult_explicit_allowed=None,
    ),
    Provider(
        slug="youtube",
        label="YouTube Live",
        available_adapter="LIVE_STREAMING_API_DOCUMENTED_ADAPTER_NOT_IMPLEMENTED",
        capability_state="OFFICIAL_LIVE_API_DOCUMENTED_NOT_CONNECTED",
        ingest_protocols=("RTMPS",),
        official_api="YouTube Live Streaming API liveStreams.insert and cdn.ingestionInfo.rtmpsIngestionAddress",
        official_docs="https://developers.google.com/youtube/data/live/guides/rtmps-ingestion",
        content_policy="SEXUALLY_GRATIFYING_EXPLICIT_CONTENT_PROHIBITED",
        adult_explicit_allowed=False,
    ),
    Provider(
        slug="tiktok",
        label="TikTok LIVE",
        available_adapter="MANUAL_ONLY_CREATOR_ELIGIBILITY_AND_TERMS_REVIEW",
        capability_state="MANUAL_ONLY",
        ingest_protocols=(),
        official_api=None,
        official_docs=None,
        content_policy="CURRENT_LIVE_ELIGIBILITY_AND_TERMS_NOT_VERIFIED",
        adult_explicit_allowed=None,
    ),
)

PROVIDER_BY_SLUG: Final[dict[str, Provider]] = {p.slug: p for p in PROVIDERS}
VALID_CONTENT_CLASSES: Final[frozenset[str]] = frozenset({
    "GENERAL", "ADULT_NON_EXPLICIT", "ADULT_EXPLICIT",
})


def evaluate_broadcast_capability(
    platform_id: str,
    content_class: str,
    *,
    account_authorized: bool = False,
    terms_reviewed: bool = False,
) -> dict:
    """Return a decision only; this function never performs network actions.

    Deliberately there is no ALLOW result until a real platform adapter is
    implemented, independently tested and enabled behind a reviewed gate.
    """
    if not isinstance(platform_id, str) or not platform_id or len(platform_id) > 40:
        return _decision("BLOCKED_INVALID_PROVIDER_ID", "invalid")
    if not isinstance(content_class, str) or content_class not in VALID_CONTENT_CLASSES:
        return _decision("BLOCKED_INVALID_CONTENT_CLASS", platform_id)

    provider = PROVIDER_BY_SLUG.get(platform_id)
    if provider is None:
        return _decision("BLOCKED_UNKNOWN_PROVIDER", platform_id)

    if content_class == "ADULT_EXPLICIT" and provider.adult_explicit_allowed is False:
        return _decision("BLOCKED_BY_PROVIDER_CONTENT_POLICY", platform_id)

    if provider.capability_state == "MANUAL_ONLY":
        return _decision("MANUAL_ONLY_NO_AUTOMATION", platform_id)

    if not provider.broadcast_adapter_implemented:
        return _decision("BLOCKED_ADAPTER_NOT_IMPLEMENTED", platform_id)

    if not account_authorized:
        return _decision("BLOCKED_ACCOUNT_NOT_AUTHORIZED", platform_id)

    if not terms_reviewed:
        return _decision("BLOCKED_TERMS_NOT_REVIEWED", platform_id)

    # No current provider in this registry reaches this branch. Keeping the
    # decision closed prevents metadata alone from authorizing a broadcast.
    return _decision("BLOCKED_RUNTIME_ADAPTER_NOT_ENABLED", platform_id)


def _decision(state: str, platform_id: str) -> dict:
    return {
        "platform_id": platform_id,
        "decision": state,
        "broadcast_authorized": False,
        "external_requests_sent": 0,
        "platform_delivery": "UNVERIFIED",
    }


def public_catalog() -> list[dict]:
    """Return metadata safe for an operator UI; never expose credentials."""
    return [
        {
            "platform_id": p.slug,
            "label": p.label,
            "implementation": p.available_adapter,
            "capability_state": p.capability_state,
            "ingest_protocols": list(p.ingest_protocols),
            "official_api": p.official_api,
            "official_docs": p.official_docs,
            "content_policy": p.content_policy,
            "adult_explicit_allowed": p.adult_explicit_allowed,
            "broadcast_operations": p.broadcast_adapter_implemented,
            "external_account_connected": False,
            "operator_action_required": "CREATE_ACCOUNT_AND_GRANT_AUTHORIZATION",
            "stream_control_capability": "NOT_AVAILABLE",
            "platform_delivery": "UNVERIFIED",
        }
        for p in PROVIDERS
    ]


def public_slot(row: dict) -> dict:
    return {
        "id": row["id"],
        "platform_id": row["platform_id"],
        "account_label": row["account_label"],
        "status": row["status"],
        "connected": False,
        "external_requests_sent": 0,
        "external_revocation_performed": False,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "next_step": "CREATE_ACCOUNT_AND_AUTHORIZE_EXTERNALLY"
        if row["status"] == "AWAITING_AUTHORIZATION"
        else "NONE" if row["status"] == "DISABLED" else "PREPARE_CONNECTION",
    }
