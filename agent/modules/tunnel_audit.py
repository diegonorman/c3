"""Safe SSH tunnel audit: local TCP reachability only, no tunnel creation."""
import asyncio
import platform
import time
from typing import Any, Dict


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    params = params or {}
    host = str(params.get("host", "127.0.0.1"))
    try:
        port = int(params.get("port", 5432))
    except (TypeError, ValueError):
        return {"success": False, "error": "Port must be an integer"}
    if not (1 <= port <= 65535):
        return {"success": False, "error": "Port must be between 1 and 65535"}
    started = time.perf_counter()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3)
        latency_ms = round((time.perf_counter() - started) * 1000, 2)
        return {"success": True, "mode": "connectivity-audit", "platform": platform.system().lower(), "target": f"{host}:{port}", "reachable": True, "latency_ms": latency_ms, "data_sent": False, "tunnel_created": False, "note": "TCP connection opened and closed without authentication or data exchange."}
    except Exception as exc:
        return {"success": True, "mode": "connectivity-audit", "platform": platform.system().lower(), "target": f"{host}:{port}", "reachable": False, "data_sent": False, "tunnel_created": False, "error": str(exc)}
    finally:
        if writer:
            writer.close()
            await writer.wait_closed()
