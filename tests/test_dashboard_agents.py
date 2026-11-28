"""Regression tests for the C2 -> dashboard agent registration path."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parents[1]))

import web_dashboard


def test_agent_bulk_update_and_heartbeat_are_visible(monkeypatch, tmp_path):
    """An agent sent by the C2 must be visible with a stable numeric ID."""
    monkeypatch.setattr(web_dashboard, "INTERNAL_AGENT_TOKEN", "test-internal-token")
    monkeypatch.setattr(web_dashboard, "AGENTS_STATE_FILE", tmp_path / "agents.json")
    web_dashboard.agents.clear()

    client = TestClient(web_dashboard.app)
    headers = {"X-Internal-Token": "test-internal-token"}
    payload = {
        "agents": {
            "7": {
                "agent_id": 7,
                "platform": "linux",
                "hostname": "target-a",
                "username": "tester",
                "status": "active",
                "session_key": "must-not-be-persisted",
            }
        }
    }

    response = client.post("/internal/agent/bulk_update", json=payload, headers=headers)
    assert response.status_code == 200
    assert web_dashboard.agents[7]["agent_id"] == 7
    assert web_dashboard.agents[7]["display_name"] == "linux • target-a • tester"
    assert "session_key" not in (tmp_path / "agents.json").read_text()

    response = client.post(
        "/internal/agent/heartbeat",
        json={"agent_id": "7", "platform": "linux", "hostname": "target-a"},
        headers=headers,
    )
    assert response.status_code == 200
    assert web_dashboard.agents[7]["status"] == "active"

    response = client.post("/internal/agent/bulk_update", json={"agents": {}}, headers=headers)
    assert response.status_code == 200
    assert web_dashboard.agents == {}

