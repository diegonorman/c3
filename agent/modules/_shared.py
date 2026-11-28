"""
Shared utilities for agent modules.
Eliminates repeated subprocess wrappers, param validation, and error formatting.
"""
import asyncio
import base64
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Optional

# ---- Constants ----------------------------------------------------------------

DEFAULT_SUBPROCESS_TIMEOUT = 15       # seconds for most tools
LONG_SUBPROCESS_TIMEOUT = 60          # compilation, injection
SENSITIVE_SUBPROCESS_TIMEOUT = 30     # lateral movement, DPAPI
MAX_OUTPUT_BYTES = 4 * 1024 * 1024    # 4 MiB per module response
LAB_ROOT = Path.home() / "c2-lab-files"  # confinement root for writes

# ---- Param helpers ------------------------------------------------------------

def params(params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Normalize params dict (replaces `params = params or {}` everywhere)."""
    return params or {}


def as_bool(value: Any, default: bool = False) -> bool:
    """Coerce truthy values from strings/bools."""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    return str(value).lower() in {"1", "true", "yes", "on"}


def as_int(value: Any, fallback: int, min_val: int = 0, max_val: int = 9999) -> int:
    """Coerce int with clamping."""
    try:
        return max(min_val, min(max_val, int(value)))
    except (TypeError, ValueError):
        return fallback


# ---- Path confinement ---------------------------------------------------------

def under_lab_root(path: Path) -> bool:
    """True if path is inside the lab files root."""
    try:
        path.expanduser().resolve().relative_to(LAB_ROOT)
        return True
    except ValueError:
        return False


def safe_path(raw: str) -> Optional[Path]:
    """Resolve a user-supplied path safely. Returns None if it doesn't exist."""
    try:
        p = Path(raw).expanduser().resolve()
        return p if p.exists() else None
    except (OSError, RuntimeError):
        return None


# ---- Subprocess wrapper -------------------------------------------------------

async def run_cmd(
    cmd: list,
    *,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
    capture: bool = True,
    env: Optional[dict] = None,
) -> Dict[str, Any]:
    """Unified subprocess runner. Returns {ok, rc, stdout, stderr, elapsed}.

    Usage:
        result = await run_cmd(["whoami"])
        if result["ok"]:
            print(result["stdout"])
    """
    start = time.monotonic()
    try:
        proc = await asyncio.wait_for(
            asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE if capture else asyncio.subprocess.DEVNULL,
                env=env or os.environ.copy(),
            ),
            timeout=timeout,
        )
        stdout, stderr = await proc.communicate()
        return {
            "ok": proc.returncode == 0,
            "rc": proc.returncode or 0,
            "stdout": stdout.decode("utf-8", errors="replace") if stdout else "",
            "stderr": stderr.decode("utf-8", errors="replace") if stderr else "",
            "elapsed": round(time.monotonic() - start, 2),
        }
    except asyncio.TimeoutError:
        return {
            "ok": False, "rc": -1,
            "stdout": "", "stderr": f"Timed out after {timeout}s",
            "elapsed": round(time.monotonic() - start, 2),
        }
    except FileNotFoundError:
        return {
            "ok": False, "rc": -1,
            "stdout": "", "stderr": f"{cmd[0]} not found",
            "elapsed": round(time.monotonic() - start, 2),
        }
    except Exception as exc:
        return {
            "ok": False, "rc": -1,
            "stdout": "", "stderr": str(exc),
            "elapsed": round(time.monotonic() - start, 2),
        }


async def run_shell(
    cmd: str,
    *,
    timeout: int = DEFAULT_SUBPROCESS_TIMEOUT,
    env: Optional[dict] = None,
) -> Dict[str, Any]:
    """Run a shell command string (for PowerShell / bash one-liners)."""
    return await run_cmd(
        cmd if isinstance(cmd, list) else ["sh", "-c", cmd],
        timeout=timeout,
        env=env,
    )


# ---- PowerShell helper --------------------------------------------------------

def ps_script(*lines: str) -> str:
    """Build a PowerShell script with -NoProfile -NonInteractive wrapper."""
    script = "\n".join(lines)
    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]


def ps_escape(value: str) -> str:
    """Escape a value for safe interpolation inside single-quoted PowerShell strings."""
    return value.replace("'", "''")


# ---- Response formatting ------------------------------------------------------

def ok(**kwargs) -> Dict[str, Any]:
    """Build a success response."""
    return {"success": True, **kwargs}


def fail(error: str, **kwargs) -> Dict[str, Any]:
    """Build a failure response."""
    return {"success": False, "error": str(error), **kwargs}


def truncate(text: str, max_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Truncate text to max_bytes, returning a UTF-8-safe string."""
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="replace") + f"\n...[truncated {len(encoded) - max_bytes} bytes]"
