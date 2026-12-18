"""OBS v5 wire-level fault injection across an application restart.

The loopback peer models OBS executing StartStream and then losing the
response. No public destination is contacted and no real broadcast occurs.
"""
import json
import threading

from fastapi.testclient import TestClient
from websockets.sync.server import serve

from adultcam.app import create_app
from adultcam.obs import auth_response

ADMIN_PASSWORD = "only-for-this-test-password"
OBS_PASSWORD = "mock-OBS-only-strong-password"
DESTINATION = "rtmps://mock-ingest.example.invalid/live"
SALT = "lM1GncleQOaCu9lT1yeUZhFYnqhsLLP1G5lAGo3ixaI="
CHALLENGE = "+IxH4CnCiqpX1rM9scsNynZzbOe4KhDeYcTNS3PDaeY="


def test_lost_start_response_stays_unknown_across_restart_and_reconciles_once(
    tmp_path, monkeypatch
):
    state = {"active": False, "drop_start_response": True}
    requests = []

    def obs_peer(ws):
        ws.send(json.dumps({
            "op": 0,
            "d": {
                "rpcVersion": 1,
                "authentication": {"salt": SALT, "challenge": CHALLENGE},
            },
        }))
        identify = json.loads(ws.recv(timeout=5))
        assert identify["op"] == 1
        assert identify["d"]["authentication"] == auth_response(
            OBS_PASSWORD, SALT, CHALLENGE
        )
        ws.send(json.dumps({"op": 2, "d": {"negotiatedRpcVersion": 1}}))

        request = json.loads(ws.recv(timeout=5))
        assert request["op"] == 6
        request_type = request["d"]["requestType"]
        requests.append(request_type)

        if request_type == "GetStreamStatus":
            response_data = {"outputActive": state["active"]}
        elif request_type == "GetStreamServiceSettings":
            response_data = {
                "streamServiceType": "rtmp_custom",
                "streamServiceSettings": {
                    "server": DESTINATION,
                    "key": "PRIVATE_STREAM_KEY_MUST_NOT_LEAK",
                },
            }
        elif request_type == "StartStream":
            state["active"] = True
            if state["drop_start_response"]:
                state["drop_start_response"] = False
                # OBS executed START, but the client never receives its reply.
                ws.close()
                return
            response_data = {}
        elif request_type == "StopStream":
            state["active"] = False
            response_data = {}
        else:
            raise AssertionError(f"Unexpected OBS request: {request_type}")

        ws.send(json.dumps({
            "op": 7,
            "d": {
                "requestType": request_type,
                "requestId": request["d"]["requestId"],
                "requestStatus": {"result": True, "code": 100},
                "responseData": response_data,
            },
        }))

    def configure_app(database_path, obs_url):
        monkeypatch.setenv("ADULTCAM_ADMIN_PASSWORD", ADMIN_PASSWORD)
        monkeypatch.setenv("ADULTCAM_DB_PATH", str(database_path))
        monkeypatch.setenv("OBS_WS_URL", obs_url)
        monkeypatch.setenv("OBS_WS_PASSWORD", OBS_PASSWORD)
        monkeypatch.setenv("ADULTCAM_OBS_ALLOWED_SERVERS", DESTINATION)
        monkeypatch.delenv("ADULTCAM_OIDC_ISSUER", raising=False)
        monkeypatch.delenv("ADULTCAM_OPERATION_MODE", raising=False)
        client = TestClient(create_app(), base_url="http://localhost")
        client.auth = ("operator", ADMIN_PASSWORD)
        client.headers["X-AdultCam-Request"] = "1"
        return client

    database_path = tmp_path / "fault-injection.sqlite3"
    with serve(obs_peer, "127.0.0.1", 0) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        obs_url = f"ws://127.0.0.1:{server.socket.getsockname()[1]}"

        with configure_app(database_path, obs_url) as first:
            attestation = first.post("/api/attestations", json={
                "adults_verified": True,
                "informed_consent": True,
                "account_authorized": True,
                "terms_checked": True,
            })
            assert attestation.status_code == 201, attestation.text

            session = first.post("/api/sessions", json={
                "title": "OBS response-loss simulation",
            })
            assert session.status_code == 201, session.text
            session_id = session.json()["id"]
            ready = first.post(
                f"/api/sessions/{session_id}/transition",
                json={"to_state": "READY"},
            )
            assert ready.status_code == 200, ready.text

            intent = first.post("/api/actions", json={
                "operation": "start_stream",
                "session_id": session_id,
                "idempotency_key": "wire-loss-start-once",
            })
            assert intent.status_code == 201, intent.text
            action_id = intent.json()["id"]

            approved = first.post(
                f"/api/actions/{action_id}/approve",
                headers={"X-AdultCam-Confirm": "I_APPROVE"},
            )
            assert approved.status_code == 200, approved.text
            assert approved.json()["receipt"]["status"] == "UNKNOWN"
            assert state["active"] is True
            assert requests.count("StartStream") == 1
            assert "PRIVATE_STREAM_KEY_MUST_NOT_LEAK" not in approved.text

        # A new app instance models process restart against the same durable DB.
        with configure_app(database_path, obs_url) as restarted:
            duplicate = restarted.post("/api/actions", json={
                "operation": "start_stream",
                "session_id": session_id,
                "idempotency_key": "wire-loss-start-after-restart",
            })
            assert duplicate.status_code == 409, duplicate.text
            assert requests.count("StartStream") == 1

            reconciliation = restarted.post(
                "/api/obs/reconcile",
                json={"action_id": action_id},
                headers={"X-AdultCam-Confirm": "I_APPROVE"},
            )
            assert reconciliation.status_code == 200, reconciliation.text
            assert reconciliation.json()["observed_active"] is True
            assert reconciliation.json()["previous_action_outcome"] == "UNKNOWN"
            assert reconciliation.json()["platform_delivery"] == "UNVERIFIED"
            assert restarted.get("/api/dashboard").json()["sessions"][0]["state"] == "LIVE_PUBLIC"
            assert requests.count("StartStream") == 1

            replay = restarted.post(
                "/api/obs/reconcile",
                json={"action_id": action_id},
                headers={"X-AdultCam-Confirm": "I_APPROVE"},
            )
            assert replay.status_code == 409
            output = (
                reconciliation.text
                + restarted.get("/api/dashboard").text
            )
            assert "PRIVATE_STREAM_KEY_MUST_NOT_LEAK" not in output

        server.shutdown()
        thread.join(timeout=3)
