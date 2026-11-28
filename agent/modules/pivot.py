"""
Pivot Module — SOCKS5 proxy, reverse port forwarding, tunnel chaining.

Actions:
  - discover: detect local TCP listeners
  - portfwd: start local port forward
  - socks5: start SOCKS5 listener
  - reverse_forward: start reverse port forward
  - chain: create multi-hop tunnel through agent chain
  - list: list active pivot sessions
  - close: close a session
"""
import asyncio
import os
import platform
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict

try:
    from ._shared import ok, fail, run_cmd
except ImportError:
    from _shared import ok, fail, run_cmd
from .pivot_engine import PivotManager, PivotSession


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Pivot management actions."""
    params = params or {}
    action = str(params.get("action", "list")).lower()

    # In production, crypto and transport come from agent context
    agent_id = params.get("agent_id", 1)
    crypto = params.get("_crypto")
    transport_send = params.get("_transport_send")

    # For testing without real agent, create dummy crypto
    if crypto is None:
        from agent.core.crypto import AgentCrypto
        crypto = AgentCrypto(agent_id=agent_id, session_key=b"0"*32, hmac_key=b"0"*32)

    async def dummy_send(data: bytes) -> bool:
        return True

    transport_send = transport_send or dummy_send

    mgr = PivotManager(agent_id, crypto, transport_send)

    if action == "discover":
        return await _discover_local_services()
    elif action == "portfwd":
        local_port = int(params.get("local_port", 8080))
        target_host = params.get("target_host", "127.0.0.1")
        target_port = int(params.get("target_port", 3389))
        bind_addr = params.get("bind_addr", "127.0.0.1")
        target_addr = f"{target_host}:{target_port}"
        listen_addr = f"0.0.0.0:{local_port}"
        session = await mgr.reverse_forward(listen_addr, target_addr, bind_addr)
        return ok(**session.to_dict())

    elif action == "socks5":
        bind_addr = params.get("bind_addr", "127.0.0.1:1080")
        target_agent_id = params.get("target_agent_id")
        session = await mgr.start_socks5(bind_addr, target_agent_id)
        return ok(**session.to_dict())

    elif action == "reverse_forward":
        listen_addr = params.get("listen_addr")
        target_addr = params.get("target_addr")
        via_agent = params.get("via_agent")
        if not listen_addr or not target_addr:
            return fail("listen_addr and target_addr required")
        session = await mgr.reverse_forward(listen_addr, target_addr, via_agent)
        return ok(**session.to_dict())

    elif action == "chain":
        agent_chain = params.get("agent_chain", [])
        target_addr = params.get("target_addr")
        if not agent_chain or not target_addr:
            return fail("agent_chain and target_addr required")
        session = await mgr.chain_through(agent_chain, target_addr)
        return ok(**session.to_dict())

    elif action == "list":
        return ok(sessions=mgr.list_sessions())

    elif action == "close":
        session_id = params.get("session_id")
        if not session_id:
            return fail("session_id required")
        await mgr.close_session(session_id)
        return ok(closed=True)

    return fail(f"Unknown action: {action}")


async def _discover_local_services() -> Dict[str, Any]:
    """Detect local TCP listeners on the agent."""
    listeners = []
    system = platform.system().lower()
    try:
        if system == "linux":
            result = await run_cmd(["ss", "-tlnp"], timeout=10)
            if result["ok"]:
                for line in result["stdout"].splitlines()[1:]:
                    parts = line.split()
                    if len(parts) >= 4:
                        local_addr = parts[3]
                        listeners.append({"address": local_addr, "method": "ss"})
        else:
            result = await run_cmd(["netstat", "-ano"], timeout=10)
            if result["ok"]:
                for line in result["stdout"].splitlines():
                    if "LISTENING" in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            listeners.append({"address": parts[1], "method": "netstat"})
    except Exception as exc:
        return fail(str(exc))
    return ok(listeners=listeners, count=len(listeners))