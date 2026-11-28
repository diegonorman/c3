"""
User-approved full-screen capture through the GNOME Wayland portal.
"""
import asyncio
import base64
import os
import subprocess
from typing import Any, Dict

try:
    from ._shared import run_cmd
except ImportError:
    async def run_cmd(*args, **kwargs):
        return {"ok": False, "stderr": "run_cmd not available"}


def _portal_request(connection, request_path: str, method: str, params, timeout: float = 6.0):
    """Call a portal method and wait for its Response signal."""
    from gi.repository import GLib, Gio

    result = {}
    loop = GLib.MainLoop()

    def on_signal(_conn, _sender, path, _iface, signal, parameters):
        if path != request_path or signal != "Response":
            return
        unpacked = parameters.unpack()
        result["code"] = unpacked[0]
        result["results"] = unpacked[1]
        loop.quit()

    proxy = Gio.DBusProxy.new_sync(
        connection, Gio.DBusProxyFlags.NONE, None,
        "org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ScreenCast", None,
    )
    reply = proxy.call_sync(method, params, Gio.DBusCallFlags.NONE, int(timeout * 1000), None)
    request_path = reply.unpack()[0]
    subscription = connection.signal_subscribe(
        None, "org.freedesktop.portal.Request", "Response", request_path,
        None, Gio.DBusSignalFlags.NONE, on_signal,
    )
    deadline = GLib.timeout_add(int(timeout * 1000), loop.quit)
    loop.run()
    GLib.source_remove(deadline)
    connection.signal_unsubscribe(subscription)
    if result.get("code") != 0:
        raise RuntimeError(f"Wayland portal request rejected (code={result.get('code')})")
    return result.get("results", {})


def _capture_frame(node_id) -> bytes:
    """Capture one frame from a PipeWire node using ffmpeg (sync, runs in thread)."""
    proc = subprocess.run(
        [
            "ffmpeg", "-hide_banner", "-loglevel", "error",
            "-f", "pipewire", "-i", str(node_id),
            "-frames:v", "1", "-f", "image2pipe", "-vcodec", "png", "pipe:1",
        ],
        capture_output=True,
        timeout=10,
    )
    if proc.returncode != 0 or not proc.stdout:
        raise RuntimeError(f"PipeWire capture failed: {proc.stderr.decode(errors='ignore').strip()}")
    return proc.stdout


def capture_wayland() -> bytes:
    """Request one monitor stream and capture one frame using PipeWire."""
    from gi.repository import Gio, GLib

    connection = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    token = f"c2{os.getpid()}"
    options = {
        "handle_token": GLib.Variant("s", token),
        "session_handle_token": GLib.Variant("s", token + "session"),
    }
    session = _portal_request(connection, "", "CreateSession", GLib.Variant("(a{sv})", (options,)))
    session_handle = session.get("session_handle")
    if hasattr(session_handle, "unpack"):
        session_handle = session_handle.unpack()
    if not session_handle:
        raise RuntimeError("Wayland portal did not return a session handle")

    select_options = {
        "types": GLib.Variant("u", 1),
        "multiple": GLib.Variant("b", False),
        "cursor_mode": GLib.Variant("u", 2),
        "handle_token": GLib.Variant("s", token + "s"),
    }
    _portal_request(connection, "", "SelectSources", GLib.Variant("(oa{sv})", (session_handle, select_options)))
    start_options = {"handle_token": GLib.Variant("s", token + "t")}
    started = _portal_request(connection, "", "Start", GLib.Variant("(osa{sv})", (session_handle, "", start_options)))
    streams = started.get("streams")
    if hasattr(streams, "unpack"):
        streams = streams.unpack()
    if not streams:
        raise RuntimeError("Wayland portal returned no monitor stream")
    node_id = streams[0][0]

    # Run the blocking ffmpeg in a thread (no event loop nesting)
    return _capture_frame(node_id)


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    try:
        data = await asyncio.wait_for(asyncio.to_thread(capture_wayland), timeout=24)
        return {"success": True, "data_b64": base64.b64encode(data).decode(), "format": "png", "method": "wayland-portal"}
    except asyncio.TimeoutError:
        return {"success": False, "error": "Wayland portal timed out; approve screen sharing in the desktop prompt", "session_type": "wayland"}
    except Exception as exc:
        return {"success": False, "error": str(exc), "session_type": "wayland"}
