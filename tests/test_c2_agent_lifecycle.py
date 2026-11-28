"""Regression tests for live C2 agent lifecycle state."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))

from c2_async_server import C2Server


def test_remove_agent_clears_live_and_command_state():
    server = C2Server()
    server.agents[7] = {"agent_id": 7, "status": "active"}
    server.command_queues[7] = object()

    server._remove_agent(7)

    assert 7 not in server.agents
    assert 7 not in server.command_queues
