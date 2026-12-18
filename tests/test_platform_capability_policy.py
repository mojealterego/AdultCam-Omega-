from adultcam.platform_registry import (
    PROVIDERS,
    evaluate_broadcast_capability,
    public_catalog,
)


def test_catalog_distinguishes_documented_api_from_implemented_adapter():
    catalog = {item["platform_id"]: item for item in public_catalog()}

    assert catalog["youtube"]["ingest_protocols"] == ["RTMPS"]
    assert "NOT_CONNECTED" in catalog["youtube"]["capability_state"]
    assert catalog["youtube"]["broadcast_operations"] is False
    assert catalog["twitch"]["ingest_protocols"] == ["RTMP"]
    assert catalog["twitch"]["broadcast_operations"] is False
    assert all(item["external_account_connected"] is False for item in catalog.values())
    assert all(item["platform_delivery"] == "UNVERIFIED" for item in catalog.values())


def test_explicit_adult_content_is_blocked_where_provider_policy_prohibits_it():
    for provider_id in ("twitch", "youtube"):
        result = evaluate_broadcast_capability(provider_id, "ADULT_EXPLICIT")
        assert result["decision"] == "BLOCKED_BY_PROVIDER_CONTENT_POLICY"
        assert result["broadcast_authorized"] is False
        assert result["external_requests_sent"] == 0


def test_manual_only_provider_never_automates_broadcast():
    result = evaluate_broadcast_capability(
        "showup", "ADULT_NON_EXPLICIT", account_authorized=True, terms_reviewed=True
    )
    assert result["decision"] == "MANUAL_ONLY_NO_AUTOMATION"
    assert result["broadcast_authorized"] is False


def test_documented_api_without_code_never_authorizes_broadcast():
    for provider_id in ("twitch", "youtube"):
        result = evaluate_broadcast_capability(
            provider_id, "GENERAL", account_authorized=True, terms_reviewed=True
        )
        assert result["decision"] == "BLOCKED_ADAPTER_NOT_IMPLEMENTED"
        assert result["platform_delivery"] == "UNVERIFIED"


def test_unknown_provider_and_invalid_content_class_fail_closed():
    assert evaluate_broadcast_capability("not-a-provider", "GENERAL")["decision"] == "BLOCKED_UNKNOWN_PROVIDER"
    assert evaluate_broadcast_capability("youtube", "UNKNOWN")["decision"] == "BLOCKED_INVALID_CONTENT_CLASS"


def test_no_provider_claims_a_live_broadcast_adapter():
    assert PROVIDERS
    assert all(provider.broadcast_adapter_implemented is False for provider in PROVIDERS)


def test_malformed_inputs_are_rejected_without_exceptions():
    assert evaluate_broadcast_capability([], "GENERAL")["decision"] == "BLOCKED_INVALID_PROVIDER_ID"
    assert evaluate_broadcast_capability("youtube", [])["decision"] == "BLOCKED_INVALID_CONTENT_CLASS"
    assert evaluate_broadcast_capability("x" * 41, "GENERAL")["decision"] == "BLOCKED_INVALID_PROVIDER_ID"
