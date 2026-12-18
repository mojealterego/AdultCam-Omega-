from fastapi.testclient import TestClient

from adultcam.app import create_app


def test_capability_endpoint_exposes_catalog_without_claiming_live_delivery(tmp_path, monkeypatch):
    password = "long-test-operator-password-verified"
    monkeypatch.setenv("ADULTCAM_ADMIN_PASSWORD", password)
    monkeypatch.setenv("ADULTCAM_DB_PATH", str(tmp_path / "capabilities.sqlite"))
    monkeypatch.setenv("ADULTCAM_OPERATION_MODE", "OFFLINE_LAB")
    monkeypatch.delenv("ADULTCAM_CHATURBATE_USERNAME", raising=False)
    monkeypatch.delenv("ADULTCAM_CHATURBATE_STATS_TOKEN", raising=False)
    monkeypatch.delenv("ADULTCAM_TWITCH_CLIENT_ID", raising=False)
    monkeypatch.delenv("ADULTCAM_TWITCH_TOKEN", raising=False)
    monkeypatch.delenv("ADULTCAM_TWITCH_BROADCASTER_ID", raising=False)

    with TestClient(create_app(), base_url="http://localhost") as client:
        client.auth = ("operator", password)
        result = client.get("/api/platforms/capabilities")
        assert result.status_code == 200, result.text
        payload = result.json()
        assert payload["verified_integrations"] == 0
        assert payload["automatic_broadcast_enabled"] is False
        assert payload["platform_delivery"] == "UNVERIFIED"

        providers = {item["platform_id"]: item for item in payload["providers"]}
        assert {"chaturbate", "twitch", "showup", "youtube", "tiktok"} <= set(providers)
        assert providers["youtube"]["runtime_capability"] == "NOT_CONFIGURED"
        assert providers["twitch"]["broadcast_operations"] is False
        assert providers["chaturbate"]["read_only_adapter_configured"] is False
        assert all(item["external_account_connected"] is False for item in providers.values())
        assert all(item["platform_delivery"] == "UNVERIFIED" for item in providers.values())
