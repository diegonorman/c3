"""Small SQLite command bus shared by the dashboard and C2 server."""
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

DB_PATH = Path(os.environ.get("COMMAND_BUS_DB", "data/command_bus.sqlite3"))


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS commands (
            cmd_id TEXT PRIMARY KEY,
            agent_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            status TEXT NOT NULL,
            result_json TEXT,
            created_at REAL NOT NULL,
            sent_at REAL,
            completed_at REAL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS agent_seq (
            agent_id INTEGER PRIMARY KEY,
            last_seq INTEGER NOT NULL,
            updated_at REAL NOT NULL
        )
    """)
    conn.commit()
    return conn


def enqueue(agent_id: int, action: str, payload: Dict[str, Any]) -> str:
    cmd_id = uuid.uuid4().hex
    with _connect() as conn:
        conn.execute(
            "INSERT INTO commands VALUES (?, ?, ?, ?, 'queued', NULL, ?, NULL, NULL)",
            (cmd_id, agent_id, action, json.dumps(payload), time.time()),
        )
    return cmd_id


def claim_next(agent_id: int) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM commands WHERE agent_id=? AND status='queued' ORDER BY created_at LIMIT 1",
            (agent_id,),
        ).fetchone()
        if not row:
            return None
        conn.execute(
            "UPDATE commands SET status='sent', sent_at=? WHERE cmd_id=? AND status='queued'",
            (time.time(), row["cmd_id"]),
        )
        # DO NOT reset agent_seq here — it's updated by server when actually sent
        conn.commit()
        return {
            "type": "command",
            "cmd_id": row["cmd_id"],
            "agent_id": row["agent_id"],
            "action": row["action"],
            "payload": json.loads(row["payload_json"]),
            "timestamp": row["created_at"],
        }


def get_agent_seq(agent_id: int) -> int:
    """Get last used sequence number for an agent (for replay protection across restarts)."""
    with _connect() as conn:
        row = conn.execute("SELECT last_seq FROM agent_seq WHERE agent_id=?", (agent_id,)).fetchone()
        return row["last_seq"] if row else 0


def set_agent_seq(agent_id: int, seq: int) -> None:
    """Set last used sequence number for an agent."""
    with _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO agent_seq (agent_id, last_seq, updated_at) VALUES (?, ?, ?)",
            (agent_id, seq, time.time()),
        )
        conn.commit()


def complete(cmd_id: str, result: Dict[str, Any]) -> None:
    with _connect() as conn:
        conn.execute(
            "UPDATE commands SET status='completed', result_json=?, completed_at=? WHERE cmd_id=?",
            (json.dumps(result), time.time(), cmd_id),
        )


def expire(cmd_id: str, reason: str = "Command timeout") -> None:
    """Mark a command as expired so it is not silently retried."""
    with _connect() as conn:
        conn.execute(
            "UPDATE commands SET status='expired', result_json=?, completed_at=? "
            "WHERE cmd_id=? AND status IN ('queued', 'sent')",
            (json.dumps({"error": reason}), time.time(), cmd_id),
        )


def get_result(cmd_id: str) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute(
            "SELECT status, result_json FROM commands WHERE cmd_id=?", (cmd_id,)
        ).fetchone()
    if not row or row["status"] != "completed" or not row["result_json"]:
        return None
    return json.loads(row["result_json"])


def recent(limit: int = 50) -> list[Dict[str, Any]]:
    """Return recent commands for the operator activity timeline."""
    limit = max(1, min(int(limit), 200))
    with _connect() as conn:
        rows = conn.execute(
            "SELECT cmd_id, agent_id, action, status, result_json, created_at, sent_at, completed_at "
            "FROM commands ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        if item.get("result_json"):
            try:
                item["result"] = json.loads(item.pop("result_json"))
            except json.JSONDecodeError:
                item["result"] = {"error": "invalid result"}
        else:
            item.pop("result_json", None)
        result.append(item)
    return result
