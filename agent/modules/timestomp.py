"""
Timestomp Module - Modify file timestamps (atime, mtime, ctime/birth).
Linux: utimensat, touch -d
Windows: SetFileTime (CreationTime, LastAccessTime, LastWriteTime)
"""
import asyncio
import os
import platform
import shutil
import stat
import subprocess
import time
from pathlib import Path
from typing import Dict, Any


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Timestomp actions: set, copy, randomize."""
    params = params or {}
    action = params.get("action", "set")
    system = platform.system().lower()

    if system == "linux":
        if action == "set":
            return await _set_linux(params)
        elif action == "copy":
            return await _copy_linux(params)
        elif action == "randomize":
            return await _randomize_linux(params)
    elif system == "windows":
        if action == "set":
            return await _set_windows(params)
        elif action == "copy":
            return await _copy_windows(params)
        elif action == "randomize":
            return await _randomize_windows(params)

    return {"success": False, "error": f"Unsupported action/platform: {action}/{system}"}


async def _set_linux(params: Dict[str, Any]) -> Dict[str, Any]:
    """Set file timestamps via utimensat (nanosecond precision)."""
    path = params.get("path")
    atime = params.get("atime")      # Unix timestamp or ISO string
    mtime = params.get("mtime")      # Unix timestamp or ISO string
    ctime = params.get("ctime")      # Not directly settable on Linux (change via chown/chmod)
    follow_symlinks = params.get("follow_symlinks", True)

    if not path or not os.path.exists(path):
        return {"success": False, "error": "path not found"}

    def parse_ts(ts):
        if ts is None:
            return None
        if isinstance(ts, (int, float)):
            return ts
        # ISO string
        try:
            return time.mktime(time.strptime(ts, "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            try:
                return time.mktime(time.strptime(ts, "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                return time.time()

    atime_parsed = parse_ts(atime)
    mtime_parsed = parse_ts(mtime)

    try:
        if follow_symlinks:
            os.utime(path, ns=(int(atime_parsed * 1e9), int(mtime_parsed * 1e9)))
        else:
            # utimensat with AT_SYMLINK_NOFOLLOW
            import fcntl
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                os.utimensat(fd, "", (int(atime_parsed * 1e9), int(mtime_parsed * 1e9)), os.AT_SYMLINK_NOFOLLOW)
            finally:
                os.close(fd)
        return {"success": True, "path": path, "atime": atime_parsed, "mtime": mtime_parsed}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _copy_linux(params: Dict[str, Any]) -> Dict[str, Any]:
    """Copy timestamps from source file to target file."""
    source = params.get("source")
    target = params.get("target")

    if not source or not target:
        return {"success": False, "error": "source and target required"}
    if not os.path.exists(source) or not os.path.exists(target):
        return {"success": False, "error": "source or target not found"}

    try:
        st = os.stat(source)
        os.utime(target, ns=(int(st.st_atime * 1e9), int(st.st_mtime * 1e9)))
        return {"success": True, "source": source, "target": target, "copied_atime": st.st_atime, "copied_mtime": st.st_mtime}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _randomize_linux(params: Dict[str, Any]) -> Dict[str, Any]:
    """Set timestamps to random values within a range."""
    path = params.get("path")
    days_back = params.get("days_back", 365)

    if not path or not os.path.exists(path):
        return {"success": False, "error": "path not found"}

    import random
    now = time.time()
    random_ts = now - random.randint(0, days_back * 86400)

    try:
        os.utime(path, ns=(int(random_ts * 1e9), int(random_ts * 1e9)))
        return {"success": True, "path": path, "new_timestamp": random_ts}
    except Exception as e:
        return {"success": False, "error": str(e)}


# ==================== WINDOWS ====================

async def _set_windows(params: Dict[str, Any]) -> Dict[str, Any]:
    """Set file timestamps via SetFileTime (CreationTime, LastAccessTime, LastWriteTime)."""
    path = params.get("path")
    creation = params.get("creation")   # Unix timestamp or ISO
    last_access = params.get("last_access")
    last_write = params.get("last_write")

    if not path or not os.path.exists(path):
        return {"success": False, "error": "path not found"}

    def to_filetime(ts):
        """Convert Unix timestamp to Windows FILETIME (100ns intervals since 1601-01-01)."""
        if ts is None:
            return None
        if isinstance(ts, str):
            try:
                ts = time.mktime(time.strptime(ts, "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                try:
                    ts = time.mktime(time.strptime(ts, "%Y-%m-%dT%H:%M:%S"))
                except ValueError:
                    ts = time.time()
        elif not isinstance(ts, (int, float)):
            ts = time.time()
        # Unix epoch (1970) to Windows epoch (1601) = 11644473600 seconds
        return int((ts + 11644473600) * 10_000_000)

    ps = f"""
$path = '{path}'
$file = [System.IO.File]::Open($path, 'Open', 'ReadWrite', 'None')

"""
    has_changes = False
    if creation is not None:
        ft = to_filetime(creation)
        ps += f"$file.CreationTimeUtc = [DateTime]::FromFileTimeUtc({ft})\n"
        has_changes = True
    if last_access is not None:
        ft = to_filetime(last_access)
        ps += f"$file.LastAccessTimeUtc = [DateTime]::FromFileTimeUtc({ft})\n"
        has_changes = True
    if last_write is not None:
        ft = to_filetime(last_write)
        ps += f"$file.LastWriteTimeUtc = [DateTime]::FromFileTimeUtc({ft})\n"
        has_changes = True

    if not has_changes:
        return {"success": False, "error": "At least one timestamp required"}

    ps += "$file.Close()\n'OK'"

    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True, "path": path}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _copy_windows(params: Dict[str, Any]) -> Dict[str, Any]:
    """Copy timestamps from source to target."""
    source = params.get("source")
    target = params.get("target")

    if not source or not target:
        return {"success": False, "error": "source and target required"}
    if not os.path.exists(source) or not os.path.exists(target):
        return {"success": False, "error": "source or target not found"}

    ps = f"""
$src = Get-Item '{source}'
$dst = Get-Item '{target}'
$dst.CreationTimeUtc = $src.CreationTimeUtc
$dst.LastAccessTimeUtc = $src.LastAccessTimeUtc
$dst.LastWriteTimeUtc = $src.LastWriteTimeUtc
'OK'
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True, "source": source, "target": target}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _randomize_windows(params: Dict[str, Any]) -> Dict[str, Any]:
    """Set timestamps to random values within a range."""
    path = params.get("path")
    days_back = params.get("days_back", 365)

    if not path or not os.path.exists(path):
        return {"success": False, "error": "path not found"}

    import random
    now = time.time()
    random_ts = now - random.randint(0, days_back * 86400)

    ft = int((random_ts + 11644473600) * 10_000_000)

    ps = f"""
$file = [System.IO.File]::Open('{path}', 'Open', 'ReadWrite', 'None')
$dt = [DateTime]::FromFileTimeUtc({ft})
$file.CreationTimeUtc = $dt
$file.LastAccessTimeUtc = $dt
$file.LastWriteTimeUtc = $dt
$file.Close()
'OK'
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True, "path": path, "new_timestamp": random_ts}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}