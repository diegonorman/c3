"""
Screenshot Module - Cross-platform screen capture.
Linux: tries import (ImageMagick), gnome-screenshot, scrot, xwd, x11grab (ffmpeg)
Windows: uses PowerShell + .NET Graphics.CopyFromScreen
"""
import asyncio
import base64
import os
import platform
import shutil
from pathlib import Path
from typing import Any, Dict

try:
    from ._shared import run_cmd, DEFAULT_SUBPROCESS_TIMEOUT, LONG_SUBPROCESS_TIMEOUT
except ImportError:
    from _shared import run_cmd, DEFAULT_SUBPROCESS_TIMEOUT, LONG_SUBPROCESS_TIMEOUT


# Methods ordered by preference: quality/speed tradeoffs
_SCREENSHOT_METHODS_LINUX = [
    ("grim", ["grim", "-t", "png", "-q", "{quality}", "{out}"], 10),
    ("import", ["import", "-window", "root", "-quality", "{quality}", "{out}"], 10),
    ("gnome-screenshot", ["gnome-screenshot", "-f", "{out}"], 10),
    ("scrot", ["scrot", "-q", "{quality}", "{out}"], 10),
    ("xwd", ["xwd", "-root", "-display", "{display}", "-out", "{out}"], 10),
    ("ffmpeg", [
        "ffmpeg", "-y", "-f", "x11grab", "-video_size", "1920x1080",
        "-i", "{display}", "-frames:v", "1", "-q:v", "{ffmpeg_q}", "{out}",
    ], 15),
]


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Capture screenshot and return base64-encoded PNG."""
    params = params or {}
    quality = params.get("quality", 80)
    display = params.get("display", ":0")

    system = platform.system().lower()
    if system == "linux":
        # On Wayland, try grim first (no portal prompt)
        if os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland" and shutil.which("grim"):
            return await _screenshot_linux(display, quality)
        if os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland":
            # Fallback to portal only if grim not available
            try:
                from .wayland_capture import run as capture_wayland
                return await capture_wayland(params)
            except Exception as exc:
                return {"success": False, "error": str(exc), "session_type": "wayland"}
        return await _screenshot_linux(display, quality)
    elif system == "windows":
        return await _screenshot_windows(quality)
    return {"success": False, "error": f"Unsupported platform: {system}"}


async def _screenshot_linux(display: str, quality: int) -> Dict[str, Any]:
    """Try multiple Linux screenshot tools in order of preference."""
    env = os.environ.copy()
    env["DISPLAY"] = display
    ffmpeg_q = max(2, min(31, int(31 - quality * 29 / 100)))

    # On Wayland, try grim first (direct capture, no portal prompt)
    if os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland" and shutil.which("grim"):
        try:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
                tmp_path = tmp.name
            result = await run_cmd(["grim", "-t", "png", "-q", str(quality), tmp_path], timeout=10)
            if result["ok"] and os.path.exists(tmp_path):
                data = Path(tmp_path).read_bytes()
                if data:
                    return {"success": True, "data_b64": base64.b64encode(data).decode(), "format": "png", "method": "grim"}
        except Exception:
            pass
        finally:
            if 'tmp_path' in locals():
                Path(tmp_path).unlink(missing_ok=True)

    for method, cmd_template, timeout in _SCREENSHOT_METHODS_LINUX:
        if method == "xwd" and not shutil.which("xwd"):
            continue
        if method == "xwd" and not shutil.which("convert"):
            continue
        if method == "ffmpeg" and not shutil.which("ffmpeg"):
            continue
        if not shutil.which(cmd_template[0]):
            continue

        tmp_path = None
        try:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
                tmp_path = tmp.name

            cmd = [
                part.format(quality=quality, display=display, out=tmp_path, ffmpeg_q=ffmpeg_q)
                for part in cmd_template
            ]
            result = await run_cmd(cmd, timeout=timeout, env=env)
            if not result["ok"]:
                continue

            data = Path(tmp_path).read_bytes()
            if not data:
                continue
            return {
                "success": True,
                "data_b64": base64.b64encode(data).decode(),
                "format": "png",
                "method": method,
            }
        except Exception:
            continue
        finally:
            if tmp_path:
                Path(tmp_path).unlink(missing_ok=True)

    return {"success": False, "error": "No screenshot tool available (install grim, imagemagick, gnome-screenshot, scrot, xwd, or ffmpeg)"}


async def _screenshot_windows(quality: int) -> Dict[str, Any]:
    """Windows screenshot using PowerShell + .NET Graphics.CopyFromScreen."""
    ps_script = f"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$screen = [System.Windows.Forms.Screen]::PrimaryScreen
$bounds = $screen.Bounds
$bitmap = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
$graphics.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$ms = New-Object System.IO.MemoryStream
$bitmap.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
[Convert]::ToBase64String($ms.ToArray())
"""
    result = await run_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
        timeout=LONG_SUBPROCESS_TIMEOUT,
    )
    if result["ok"] and result["stdout"].strip():
        return {
            "success": True,
            "data_b64": result["stdout"].strip(),
            "format": "png",
            "method": "powershell-gdi",
        }
    return {"success": False, "error": f"PowerShell failed: {result['stderr'].strip()}"}


# ==================== OCR ====================

async def ocr_image(image_input: str) -> Dict[str, Any]:
    """OCR on a base64 image or file path using pytesseract."""
    try:
        import pytesseract
        from PIL import Image
        import io

        if image_input.startswith("data:image"):
            image_input = image_input.split(",", 1)[1]

        if len(image_input) > 500 and not image_input.startswith("/"):
            img = Image.open(io.BytesIO(base64.b64decode(image_input)))
        else:
            img = Image.open(image_input)

        text = pytesseract.image_to_string(img)
        return {"success": True, "text": text, "length": len(text)}
    except ImportError:
        return {"success": False, "error": "pytesseract or Pillow not installed (pip install pytesseract Pillow)"}
    except Exception as e:
        return {"success": False, "error": str(e)}
