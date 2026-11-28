"""
Webcam Module - Cross-platform webcam capture.
Linux: fswebcam, v4l2 (ffmpeg), cheese
Windows: PowerShell + DirectShow / MediaFoundation
"""
import asyncio
import base64
import os
import platform
import shutil
import subprocess
import tempfile
from typing import Dict, Any


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Capture single frame from webcam and return base64 JPEG."""
    params = params or {}
    if str(params.get("action", "capture")).lower() in {"list", "list_devices", "devices", "detect"}:
        return await _list_devices()
    try:
        device = int(params.get("device", 0))       # /dev/videoX index
        quality = max(1, min(100, int(params.get("quality", 85))))
    except (TypeError, ValueError):
        return {"success": False, "error": "device and quality must be numeric"}
    resolution = str(params.get("resolution", "640x480"))
    if not __import__("re").fullmatch(r"[1-9][0-9]{2,4}x[1-9][0-9]{2,4}", resolution):
        return {"success": False, "error": "resolution must use WIDTHxHEIGHT"}
    system = platform.system().lower()

    if system == "linux":
        return await _webcam_linux(device, resolution, quality)
    elif system == "windows":
        return await _webcam_windows(resolution, quality)
    else:
        return {"success": False, "error": f"Unsupported platform: {system}"}


async def _list_devices() -> Dict[str, Any]:
    """Enumerate camera devices without opening or capturing from them."""
    system = platform.system().lower()
    if system == "linux":
        devices = []
        for path in sorted(__import__("pathlib").Path("/dev").glob("video*")):
            item = {"id": str(path), "path": str(path), "name": path.name}
            if shutil.which("v4l2-ctl"):
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "v4l2-ctl", "-d", str(path), "--all",
                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                    )
                    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
                    for line in stdout.decode(errors="ignore").splitlines():
                        if line.lower().startswith("card type"):
                            item["name"] = line.split(":", 1)[-1].strip()
                        elif line.lower().startswith("driver name"):
                            item["driver"] = line.split(":", 1)[-1].strip()
                except Exception:
                    pass
            devices.append(item)
        return {"success": True, "platform": "linux", "devices": devices, "count": len(devices), "note": "video nodes may include non-camera capture devices"}
    if system == "windows":
        if not shutil.which("powershell"):
            return {"success": False, "error": "PowerShell unavailable for camera enumeration"}
        ps = "Get-PnpDevice -PresentOnly | Where-Object { $_.Class -in @('Camera','Image') } | Select-Object FriendlyName,InstanceId,Status,Class | ConvertTo-Json -Compress"
        try:
            proc = await asyncio.create_subprocess_exec("powershell", "-NoProfile", "-NonInteractive", "-Command", ps, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
            if proc.returncode != 0:
                return {"success": False, "error": stderr.decode(errors="ignore").strip() or "Camera enumeration failed"}
            import json
            raw = json.loads(stdout.decode(errors="ignore") or "[]")
            devices = raw if isinstance(raw, list) else ([raw] if raw else [])
            return {"success": True, "platform": "windows", "devices": devices, "count": len(devices)}
        except Exception as exc:
            return {"success": False, "error": str(exc)}
    return {"success": False, "error": f"Unsupported platform: {system}"}


async def _webcam_linux(device: int, resolution: str, quality: int) -> Dict[str, Any]:
    device_path = f"/dev/video{device}"
    if not os.path.exists(device_path):
        # Try to find first available
        for i in range(10):
            if os.path.exists(f"/dev/video{i}"):
                device_path = f"/dev/video{i}"
                break
    if not os.path.exists(device_path):
        devices = sorted(str(p) for p in __import__("pathlib").Path("/dev").glob("video*"))
        return {"success": False, "error": "No webcam device found", "checked": device_path, "devices": devices}

    available_tools = [name for name in ("fswebcam", "ffmpeg", "v4l2-ctl") if shutil.which(name)]
    if not available_tools:
        return {"success": False, "error": "Webcam device found, but no capture tool is installed", "device": device_path, "install": ["fswebcam", "ffmpeg", "v4l2-ctl"]}

    errors = []
    # Method 1: fswebcam (most common, simple)
    if shutil.which("fswebcam"):
        try:
            with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
                tmp_path = tmp.name
            proc = await asyncio.create_subprocess_exec(
                "fswebcam", "-d", device_path, "-r", resolution,
                "--jpeg", str(quality), "--no-banner", tmp_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
            if proc.returncode == 0 and os.path.exists(tmp_path):
                data = open(tmp_path, "rb").read()
                os.unlink(tmp_path)
                if data.startswith(b"\xff\xd8"):
                    return {"success": True, "data_b64": base64.b64encode(data).decode(), "format": "jpeg", "method": "fswebcam", "device": device_path}
            errors.append(f"fswebcam: {stderr.decode(errors='ignore').strip()[-300:]}")
        except Exception as exc:
            errors.append(f"fswebcam: {exc}")
            if 'tmp_path' in locals():
                os.unlink(tmp_path)

    # Method 2: ffmpeg (v4l2)
    if shutil.which("ffmpeg"):
        try:
            with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
                tmp_path = tmp.name
            proc = await asyncio.create_subprocess_exec(
                "ffmpeg", "-y", "-f", "v4l2", "-video_size", resolution,
                "-i", device_path, "-frames:v", "1", "-q:v", str(int(31 - quality * 30 / 100)), tmp_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
            if proc.returncode == 0 and os.path.exists(tmp_path):
                data = open(tmp_path, "rb").read()
                os.unlink(tmp_path)
                if data.startswith(b"\xff\xd8"):
                    return {"success": True, "data_b64": base64.b64encode(data).decode(), "format": "jpeg", "method": "ffmpeg", "device": device_path}
            errors.append(f"ffmpeg: {stderr.decode(errors='ignore').strip()[-300:]}")
        except Exception as exc:
            errors.append(f"ffmpeg: {exc}")
            if 'tmp_path' in locals():
                os.unlink(tmp_path)

    # Method 3: v4l2-ctl + dd (raw capture)
    if shutil.which("v4l2-ctl"):
        try:
            with tempfile.NamedTemporaryFile(suffix=".jpg", delete=False) as tmp:
                tmp_path = tmp.name
            # Set format
            proc1 = await asyncio.create_subprocess_exec(
                "v4l2-ctl", "-d", device_path, "--set-fmt-video", f"width={resolution.split('x')[0]},height={resolution.split('x')[1]},pixelformat=MJPG",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            await proc1.communicate()
            # Capture frame
            proc2 = await asyncio.create_subprocess_exec(
                "dd", "if="+device_path, "of="+tmp_path, "bs=1M", "count=1",
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            await asyncio.wait_for(proc2.communicate(), timeout=10)
            if proc2.returncode == 0 and os.path.exists(tmp_path):
                data = open(tmp_path, "rb").read()
                os.unlink(tmp_path)
                if data.startswith(b"\xff\xd8"):
                    return {"success": True, "data_b64": base64.b64encode(data).decode(), "format": "jpeg", "method": "v4l2-ctl", "device": device_path}
        except Exception as exc:
            errors.append(f"v4l2-ctl: {exc}")
            if 'tmp_path' in locals():
                os.unlink(tmp_path)

    return {"success": False, "error": "Webcam capture failed", "device": device_path, "tools": available_tools, "attempts": errors}


async def _webcam_windows(resolution: str, quality: int) -> Dict[str, Any]:
    """Windows webcam via PowerShell + DirectShow / MediaFoundation."""
    ps = f"""
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

$width, $height = {resolution.split('x')[0]}, {resolution.split('x')[1]}
$capture = New-Object System.Windows.Forms.WebCamCapture
$capture.CaptureWidth = $width
$capture.CaptureHeight = $height
$capture.FrameNumber = 0
$capture.Start()

# Wait for frame
Start-Sleep -Milliseconds 500
$bmp = $capture.GetCurrentFrame()
if ($bmp) {{
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Jpeg)
    [Convert]::ToBase64String($ms.ToArray())
}} else {{
    exit 1
}}
"""
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell", "-NoProfile", "-NonInteractive", "-Command", ps,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=15)
        if proc.returncode == 0:
            b64 = stdout.decode().strip()
            if b64:
                return {"success": True, "data_b64": b64, "format": "jpeg", "method": "webcamcapture"}
        return {"success": False, "error": f"Webcam capture failed: {stderr.decode().strip()}"}
    except Exception as e:
        return {"success": False, "error": str(e)}
