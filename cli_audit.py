#!/usr/bin/env python3
"""
C2 Framework - Audit Log CLI
Verify, export, and view the immutable audit log.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from audit_log import ImmutableAuditLog


def main():
    parser = argparse.ArgumentParser(description="C2 Audit Log Tool")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p = subparsers.add_parser("verify", help="Verify audit log chain integrity")
    p.add_argument("--log", default="logs/audit.jsonl", help="Audit log path")

    p = subparsers.add_parser("tail", help="Show last N entries")
    p.add_argument("--log", default="logs/audit.jsonl")
    p.add_argument("-n", type=int, default=20)

    p = subparsers.add_parser("export", help="Export audit log to JSON or CSV")
    p.add_argument("--log", default="logs/audit.jsonl")
    p.add_argument("--output", "-o", required=True)
    p.add_argument("--format", choices=["json", "csv"], default="json")

    p = subparsers.add_parser("show", help="Show full audit log (human readable)")
    p.add_argument("--log", default="logs/audit.jsonl")

    args = parser.parse_args()

    log = ImmutableAuditLog(args.log)

    if args.command == "verify":
        result = log.verify()
        print(json.dumps(result, indent=2))
        if not result["valid"]:
            sys.exit(1)

    elif args.command == "tail":
        entries = log.tail(args.n)
        for e in entries:
            ts = e.timestamp
            from datetime import datetime
            dt = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
            agent = f"agent:{e.agent_id}" if e.agent_id else "system"
            details = json.dumps(e.details, separators=(",", ":")) if e.details else ""
            print(f"[{dt}] seq={e.seq} op={e.operator} action={e.action} {agent} {details}")

    elif args.command == "export":
        out = log.export(args.output, args.format)
        print(f"[+] Exported to {out}")

    elif args.command == "show":
        if not log.log_path.exists():
            print("Log file does not exist")
            return
        with open(log.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                e = json.loads(line)
                ts = e.get("timestamp", 0)
                from datetime import datetime
                dt = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
                agent = f"agent:{e.get('agent_id')}" if e.get("agent_id") else "system"
                details = json.dumps(e.get("details", {}), separators=(",", ":"))
                print(f"[{dt}] seq={e.get('seq')} op={e.get('operator')} action={e.get('action')} {agent} {details}")


if __name__ == "__main__":
    main()