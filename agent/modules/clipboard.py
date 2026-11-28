"""
Clipboard Module - Cross-platform clipboard access.
Linux: xclip, wl-clipboard (Wayland), xsel
Windows: PowerShell Get-Clipboard / .NET Clipboard
"""
import asyncio
import platform
import shutil
import subprocess
from typing import Dict, Any


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Get or set clipboard content."""
    params = params or {}
    action = params.get("action", "get")  # "get" or "set"
    content = params.get("content", "")   # for "set"
    system = platform.system().lower()

    if system == "linux":
        return await _clipboard_linux(action, content)
    elif system == "windows":
        return await _clipboard_windows(action, content)
    else:
        return {"success": False, "error": f"Unsupported platform: {system}"}


async def _clipboard_linux(action: str, content: str) -> Dict[str, Any]:
    env = {"DISPLAY": ":0"}

    # Priority: wl-clipboard (Wayland) > xclip > xsel
    if action == "get":
        # Try wl-paste (Wayland)
        if shutil.which("wl-paste"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "wl-paste", "--no-newline",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                if proc.returncode == 0:
                    return {"success": True, "content": stdout.decode("utf-8", errors="ignore"), "method": "wl-paste"}
            except Exception:
                pass

        # Try xclip
        if shutil.which("xclip"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "xclip", "-selection", "clipboard", "-o",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                if proc.returncode == 0:
                    return {"success": True, "content": stdout.decode("utf-8", errors="ignore"), "method": "xclip"}
            except Exception:
                pass

        # Try xsel
        if shutil.which("xsel"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "xsel", "--clipboard", "--output",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                if proc.returncode == 0:
                    return {"success": True, "content": stdout.decode("utf-8", errors="ignore"), "method": "xsel"}
            except Exception:
                pass

        return {"success": False, "error": "No clipboard tool available (install wl-clipboard, xclip, or xsel)"}

    else:  # set
        if shutil.which("wl-copy"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "wl-copy",
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await proc.communicate(input=content.encode(), timeout=5)
                if proc.returncode == 0:
                    return {"success": True, "method": "wl-copy"}
            except Exception:
                pass

        if shutil.which("xclip"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "xclip", "-selection", "clipboard",
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await proc.communicate(input=content.encode(), timeout=5)
                if proc.returncode == 0:
                    return {"success": True, "method": "xclip"}
            except Exception:
                pass

        if shutil.which("xsel"):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "xsel", "--clipboard", "--input",
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await proc.communicate(input=content.encode(), timeout=5)
                if proc.returncode == 0:
                    return {"success": True, "method": "xsel"}
            except Exception:
                pass

        return {"success": False, "error": "No clipboard tool available for set"}


async def _clipboard_windows(action: str, content: str) -> Dict[str, Any]:
    if action == "get":
        ps = """
Add-Type -AssemblyName System.Windows.Forms
$clip = [System.Windows.Forms.Clipboard]::GetText()
if ($clip) { Write-Output $clip } else { exit 1 }
"""
        try:
            proc = await asyncio.create_subprocess_exec(
                "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
            if proc.returncode == 0 and stdout.strip():
                return {"success": True, "content": stdout.decode("utf-8", errors="ignore").rstrip("\r\n"), "method": "winforms"}
            return {"success": False, "error": f"Clipboard empty or error: {stderr.decode().strip()}"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    else:  # set
        # Escape for PowerShell
        escaped = content.replace("'", "''").replace('"', '""')
        ps = f"""
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Clipboard]::SetText('{escaped}')
"""
        try:
            proc = await asyncio.create_subprocess_exec(
                "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            await asyncio.wait_for(proc.communicate(), timeout=10)
            if proc.returncode == 0:
                return {"success": True, "method": "winforms"}
            return {"success": False, "error": "Failed to set clipboard"}
        except Exception as e:
            return {"success": False, "error": str(e)}