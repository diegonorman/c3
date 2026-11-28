"""
Registry Module - Windows Registry read/write/delete.
Linux: no-op (returns platform error)
"""
import asyncio
import platform
import subprocess
from typing import Dict, Any, List


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Registry actions: read, write, delete, enumerate."""
    params = params or {}
    action = params.get("action", "read")
    system = platform.system().lower()

    if system != "windows":
        return {"success": False, "error": "Registry module only available on Windows"}

    if action == "read":
        return await _read(params)
    elif action == "write":
        return await _write(params)
    elif action == "delete":
        return await _delete(params)
    elif action == "enumerate":
        return await _enumerate(params)
    elif action == "create_key":
        return await _create_key(params)
    elif action == "delete_key":
        return await _delete_key(params)

    return {"success": False, "error": f"Unknown action: {action}"}


async def _read(params: Dict[str, Any]) -> Dict[str, Any]:
    """Read registry value."""
    hive = params.get("hive", "HKCU")  # HKCU, HKLM, HKCR, HKU, HKCC
    path = params.get("path")
    name = params.get("name", "")  # empty = default value

    if not path:
        return {"success": False, "error": "path required"}

    ps = f"""
$reg = Get-ItemProperty -Path "Registry::{hive}\\{path}" -Name '{name}' -ErrorAction SilentlyContinue
if ($reg) {{
    $val = $reg.'{name}' if ('{name}' -ne '') else $reg.''
    $type = $null
    try {{ $type = (Get-ItemProperty -Path "Registry::{hive}\\{path}" | Get-Member -Name '{name}').Definition }} catch {{ }}
    @{{ Value = $val; Type = $type }} | ConvertTo-Json
}} else {{
    @{{ Error = "Value not found" }} | ConvertTo-Json
}}
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            import json
            return json.loads(stdout.decode())
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _write(params: Dict[str, Any]) -> Dict[str, Any]:
    """Write registry value."""
    hive = params.get("hive", "HKCU")
    path = params.get("path")
    name = params.get("name", "")
    value = params.get("value")
    vtype = params.get("type", "String")  # String, DWord, QWord, Binary, ExpandString, MultiString

    if not path:
        return {"success": False, "error": "path required"}

    # Build PowerShell New-ItemProperty command
    if vtype == "DWord":
        val = f"0x{value:X}" if isinstance(value, int) else value
        ps_val = f"-Value {val} -PropertyType DWord"
    elif vtype == "QWord":
        val = f"0x{value:X}" if isinstance(value, int) else value
        ps_val = f"-Value {val} -PropertyType QWord"
    elif vtype == "Binary":
        if isinstance(value, str):
            b64 = value
        else:
            import base64
            b64 = base64.b64encode(value).decode()
        ps_val = f"-Value ([Convert]::FromBase64String('{b64}')) -PropertyType Binary"
    elif vtype == "ExpandString":
        ps_val = f"-Value '{value}' -PropertyType ExpandString"
    elif vtype == "MultiString":
        if isinstance(value, list):
            ps_val = f"-Value @('{'; '.join(value)}') -PropertyType MultiString"
        else:
            ps_val = f"-Value '{value}' -PropertyType MultiString"
    else:  # String
        ps_val = f"-Value '{value}' -PropertyType String"

    ps = f"""
New-ItemProperty -Path "Registry::{hive}\\{path}" -Name '{name}' {ps_val} -Force | Out-Null
"OK"
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _delete(params: Dict[str, Any]) -> Dict[str, Any]:
    """Delete registry value."""
    hive = params.get("hive", "HKCU")
    path = params.get("path")
    name = params.get("name")

    if not path or not name:
        return {"success": False, "error": "path and name required"}

    ps = f"""
Remove-ItemProperty -Path "Registry::{hive}\\{path}" -Name '{name}' -ErrorAction SilentlyContinue
"OK"
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _enumerate(params: Dict[str, Any]) -> Dict[str, Any]:
    """Enumerate subkeys and values under a key."""
    hive = params.get("hive", "HKCU")
    path = params.get("path")

    if not path:
        return {"success": False, "error": "path required"}

    ps = f"""
$key = Get-Item "Registry::{hive}\\{path}" -ErrorAction SilentlyContinue
if ($key) {{
    $subkeys = $key.GetSubKeyNames()
    $values = @()
    foreach ($v in $key.GetValueNames()) {{
        $val = $key.GetValue($v)
        $type = $key.GetValueKind($v)
        $values += @{{ Name = $v; Value = $val; Type = $type.ToString() }}
    }}
    @{{ Subkeys = $subkeys; Values = $values }} | ConvertTo-Json
}} else {{
    @{{ Error = "Key not found" }} | ConvertTo-Json
}}
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            import json
            return json.loads(stdout.decode())
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _create_key(params: Dict[str, Any]) -> Dict[str, Any]:
    """Create registry key."""
    hive = params.get("hive", "HKCU")
    path = params.get("path")

    if not path:
        return {"success": False, "error": "path required"}

    ps = f"""
New-Item -Path "Registry::{hive}\\{path}" -Force | Out-Null
"OK"
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _delete_key(params: Dict[str, Any]) -> Dict[str, Any]:
    """Delete registry key (recursive)."""
    hive = params.get("hive", "HKCU")
    path = params.get("path")

    if not path:
        return {"success": False, "error": "path required"}

    ps = f"""
Remove-Item -Path "Registry::{hive}\\{path}" -Recurse -Force -ErrorAction SilentlyContinue
"OK"
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
        if proc.returncode == 0:
            return {"success": True}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}