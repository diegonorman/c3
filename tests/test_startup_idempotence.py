"""Regression tests for stable startup identity and payload provisioning."""

import sys
import asyncio
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))

import cli
from secure_payload_server import PayloadServer


def test_c2_host_is_persisted_for_restart(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "PROJECT_DIR", tmp_path)
    monkeypatch.delenv("C2_HOST", raising=False)

    cli._save_host("c2.example.com")

    assert cli._load_saved_host() == "c2.example.com"
    assert (tmp_path / ".c2-host").read_text() == "c2.example.com\n"


def test_payload_uses_configured_public_c2_identity(monkeypatch):
    monkeypatch.setenv("C2_PUBLIC_HOST", "c2.example.com")
    monkeypatch.setenv("C2_PUBLIC_PORT", "4444")

    class Request:
        headers = {"Host": "download.example.com:8000"}
        remote = "192.0.2.10"

    assert PayloadServer()._public_c2_endpoint(Request()) == ("c2.example.com", 4444)


def test_auto_stage_accepts_token_aliases_and_forwards_token(monkeypatch):
    async def exercise(alias):
        server = PayloadServer(auth_token="one-time-token")
        captured = {}

        def fake_stager(platform, agent_id, host, port, token, use_tls, payload_port):
            captured["token"] = token
            return "#!/bin/bash\necho ok\n"

        server._generate_universal_stager = fake_stager

        class Request:
            headers = {"User-Agent": "curl Linux"}
            query = {alias: "one-time-token", "os": "linux"}
            remote = "127.0.0.1"

        response = await server.handle_auto_stage(Request())
        assert response.status == 200
        assert captured["token"] == "one-time-token"

    asyncio.run(exercise("t"))
    asyncio.run(exercise("token"))

