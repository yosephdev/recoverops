import importlib

from fastapi.testclient import TestClient


def test_guarded_incident_lifecycle(monkeypatch, tmp_path):
    monkeypatch.setenv("RECOVEROPS_FORCE_DEMO", "true")
    monkeypatch.setenv("RECOVEROPS_DB_PATH", str(tmp_path / "recoverops-test.db"))

    import app.main as main

    main = importlib.reload(main)
    with TestClient(main.app) as client:
        assert client.get("/api/health").status_code == 200

        response = client.post(
            "/api/incidents/analyze",
            json={"alert": "Checkout is slow after the release; diagnose and safely fix it."},
        )
        assert response.status_code == 200
        incident = response.json()
        assert incident["status"] == "awaiting_approval"
        assert len(incident["tool_trace"]) >= 3

        blocked = client.post(
            f"/api/incidents/{incident['id']}/execute",
            json={"approval_token": "invalid-token-value"},
        )
        assert blocked.status_code == 403

        approved = client.post(
            f"/api/incidents/{incident['id']}/approve",
            json={"approver": "Test incident commander"},
        )
        assert approved.status_code == 200
        token = approved.json()["approval_token"]

        executed = client.post(
            f"/api/incidents/{incident['id']}/execute",
            json={"approval_token": token},
        )
        assert executed.status_code == 200
        assert executed.json()["status"] == "resolved"
        assert executed.json()["execution"]["verified"] is True

        replay = client.post(
            f"/api/incidents/{incident['id']}/execute",
            json={"approval_token": token},
        )
        assert replay.status_code == 403


def test_policy_blocks_irreversible_commands():
    from app.main import evaluate

    decision = evaluate(
        {
            "name": "unsafe cleanup",
            "description": "remove everything",
            "command": "rm -rf /",
            "scope": "production-wide",
            "reversible": False,
        }
    )
    assert decision["blocked"] is True
    assert decision["risk"] == "critical"
