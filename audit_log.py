"""
Immutable audit logging for authorized C2 engagements.

Appends tamper-evident log entries with SHA-256 hash chaining.
Each entry contains the hash of the previous entry, so any modification,
insertion, or deletion breaks the chain and is detectable on verification.
"""
import asyncio
import hashlib
import json
import os
import secrets
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure project root on path
sys.path.insert(0, str(Path(__file__).parent.parent))


@dataclass
class AuditEntry:
    """Single immutable audit log entry."""
    seq: int
    timestamp: float
    operator: str
    action: str
    agent_id: Optional[int]
    details: Dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_line(self) -> str:
        """Serialize as a single JSON line (append-only storage)."""
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True)


class ImmutableAuditLog:
    """
    Append-only audit log with SHA-256 hash chaining.

    Storage format: one JSON object per line, newest at bottom.
    Chain verification walks the whole file and recomputes each entry_hash.
    """

    def __init__(self, log_path: str = "logs/audit.jsonl"):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = asyncio.Lock()
        self._last_hash: Optional[str] = None
        self._seq: int = 0
        self._initialized = False

    async def _load_state(self):
        """Scan existing file to reconstruct last hash and sequence number."""
        self._last_hash = "0" * 64  # genesis
        self._seq = 0

        if not self.log_path.exists():
            return

        # Read lines concurrently-safe; we only load at startup
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    # Corrupted line — stop chain here (or could raise)
                    break
                self._seq = entry.get("seq", self._seq) + 1
                self._last_hash = entry.get("entry_hash", self._last_hash)

        self._initialized = True

    async def append(self, operator: str, action: str,
                     agent_id: Optional[int] = None,
                     details: Optional[Dict[str, Any]] = None) -> AuditEntry:
        """Append a new tamper-evident entry."""
        async with self._lock:
            if not self._initialized:
                await self._load_state()

            seq = self._seq + 1
            prev_hash = self._last_hash or "0" * 64
            details = details or {}

            entry_dict = {
                "seq": seq,
                "timestamp": time.time(),
                "operator": operator,
                "action": action,
                "agent_id": agent_id,
                "details": details,
                "prev_hash": prev_hash,
            }

            # Compute hash over canonical JSON of the entry (excluding entry_hash itself)
            canonical = json.dumps(entry_dict, separators=(",", ":"), sort_keys=True).encode()
            entry_hash = hashlib.sha256(canonical).hexdigest()

            entry = AuditEntry(
                seq=seq,
                timestamp=entry_dict["timestamp"],
                operator=operator,
                action=action,
                agent_id=agent_id,
                details=details,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )

            line = entry.to_line() + "\n"
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())

            self._seq = seq
            self._last_hash = entry_hash
            return entry

    def verify(self) -> Dict[str, Any]:
        """
        Verify the entire chain integrity.

        Returns:
            dict with 'valid': bool, 'entries': int,
            'first_broken_seq': Optional[int], 'message': str
        """
        if not self.log_path.exists():
            return {"valid": True, "entries": 0,
                    "first_broken_seq": None, "message": "Empty log"}

        prev_hash = "0" * 64
        expected_seq = 0
        entries = 0

        with open(self.log_path, "r", encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return {
                        "valid": False,
                        "entries": entries,
                        "first_broken_seq": line_no,
                        "message": f"Line {line_no}: invalid JSON",
                    }

                entries += 1

                # Check sequence
                seq = entry.get("seq")
                expected_seq += 1
                if seq != expected_seq:
                    return {
                        "valid": False,
                        "entries": entries,
                        "first_broken_seq": seq,
                        "message": f"Sequence gap: expected {expected_seq}, got {seq}",
                    }

                # Check prev_hash linkage
                if entry.get("prev_hash") != prev_hash:
                    return {
                        "valid": False,
                        "entries": entries,
                        "first_broken_seq": seq,
                        "message": f"Hash chain broken at seq {seq}: prev_hash mismatch",
                    }

                # Recompute entry_hash
                entry_copy = {k: v for k, v in entry.items() if k != "entry_hash"}
                canonical = json.dumps(entry_copy, separators=(",", ":"), sort_keys=True).encode()
                computed_hash = hashlib.sha256(canonical).hexdigest()
                if computed_hash != entry.get("entry_hash"):
                    return {
                        "valid": False,
                        "entries": entries,
                        "first_broken_seq": seq,
                        "message": f"Hash mismatch at seq {seq}",
                    }

                prev_hash = entry.get("entry_hash")

        return {
            "valid": True,
            "entries": entries,
            "first_broken_seq": None,
            "message": f"Chain valid: {entries} entries verified",
        }

    async def export(self, output_path: str, format: str = "json") -> str:
        """Export audit log to JSON or CSV."""
        entries: List[Dict[str, Any]] = []
        if self.log_path.exists():
            with open(self.log_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entries.append(json.loads(line))

        out_path = Path(output_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if format == "json":
            out_path.write_text(json.dumps(entries, indent=2))
        elif format == "csv":
            import csv
            if not entries:
                out_path.write_text("")
            else:
                fieldnames = ["seq", "timestamp", "operator", "action",
                              "agent_id", "details", "prev_hash", "entry_hash"]
                with open(out_path, "w", newline="", encoding="utf-8") as f:
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()
                    for e in entries:
                        e_copy = dict(e)
                        e_copy["details"] = json.dumps(e.get("details", {}), sort_keys=True)
                        writer.writerow(e_copy)
        else:
            raise ValueError(f"Unsupported format: {format}")

        return str(out_path)

    def tail(self, n: int = 10) -> List[AuditEntry]:
        """Return last N entries."""
        entries: List[AuditEntry] = []
        if not self.log_path.exists():
            return entries
        with open(self.log_path, "r", encoding="utf-8") as f:
            lines = [l.strip() for l in f if l.strip()]
        for line in lines[-n:]:
            data = json.loads(line)
            entries.append(AuditEntry(**data))
        return entries


# Global instance (lazy initialized)
AUDIT_LOG: Optional[ImmutableAuditLog] = None


def get_audit_log() -> ImmutableAuditLog:
    global AUDIT_LOG
    if AUDIT_LOG is None:
        AUDIT_LOG = ImmutableAuditLog()
    return AUDIT_LOG


async def audit(action: str, operator: str,
                agent_id: Optional[int] = None,
                details: Optional[Dict[str, Any]] = None) -> AuditEntry:
    """Convenience wrapper for appending audit entries."""
    log = get_audit_log()
    return await log.append(operator=operator, action=action,
                            agent_id=agent_id, details=details)
