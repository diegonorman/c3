"""
File Browser Module - Directory listing with metadata for tree view.
Returns structured JSON for Dashboard rendering.
"""
import asyncio
import os
import platform
import stat
import sys
import base64
from pathlib import Path
from typing import Dict, Any, List


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """List directory contents with metadata."""
    params = params or {}
    action = str(params.get("action", "list")).lower()
    if action == "read":
        return await _read_file(params.get("path", ""))
    if action == "write":
        return await _write_file(params)
    if action == "download":
        return await _download_file(params.get("path", ""))
    if action == "upload":
        return await _upload_file(params)
    path = params.get("path", "/")
    def as_bool(value: Any) -> bool:
        return value if isinstance(value, bool) else str(value).lower() in {"1", "true", "yes", "on"}

    recursive = as_bool(params.get("recursive", False))
    try:
        max_depth = max(0, min(int(params.get("max_depth", 3)), 8))
    except (TypeError, ValueError):
        return {"success": False, "error": "max_depth must be an integer"}
    include_hidden = as_bool(params.get("include_hidden", False))
    try:
        max_entries = max(50, min(int(params.get("max_entries", 1000)), 5000))
    except (TypeError, ValueError):
        return {"success": False, "error": "max_entries must be an integer"}

    try:
        root = Path(path).expanduser().resolve()
        if not root.exists():
            return {"success": False, "error": f"Path not found: {path}"}
        if not root.is_dir():
            return {"success": False, "error": f"Not a directory: {path}"}

        entries = await _list_dir(root, recursive, max_depth, 0, include_hidden, set(), max_entries)
        return {
            "success": True,
            "path": str(root),
            "entries": entries,
            "platform": platform.system().lower()
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


def _write_root() -> Path:
    return Path(os.environ.get("C2_FILEBROWSER_WRITE_ROOT", Path.home() / "c2-lab-files")).expanduser().resolve()


def _under_root(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


async def _read_file(raw_path: str) -> Dict[str, Any]:
    """Read a bounded, read-only text preview from any readable path."""
    try:
        path = Path(str(raw_path)).expanduser().resolve()
        if not path.is_file():
            return {"success": False, "error": "Not a file"}
        if path.stat().st_size > 1024 * 1024:
            return {"success": False, "error": "Preview limited to 1 MiB"}
        data = path.read_bytes()
        if b"\x00" in data:
            return {"success": False, "error": "Binary files cannot be previewed"}
        return {"success": True, "path": str(path), "content": data.decode("utf-8", errors="replace"), "size": len(data), "editable": True}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


async def _write_file(params: Dict[str, Any]) -> Dict[str, Any]:
    """Write only inside the configured disposable lab root."""
    try:
        path = Path(str(params.get("path", ""))).expanduser().resolve()
        root = _write_root()
        if not _under_root(path, root):
            return {"success": False, "error": f"Write is limited to {root}"}
        content = str(params.get("content", ""))
        if len(content.encode()) > 1024 * 1024:
            return {"success": False, "error": "Write limited to 1 MiB"}
        root.mkdir(parents=True, exist_ok=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return {"success": True, "path": str(path), "size": len(content.encode()), "action": "write"}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


async def _download_file(raw_path: str) -> Dict[str, Any]:
    try:
        path = Path(str(raw_path)).expanduser().resolve()
        root = _write_root()
        if not _under_root(path, root):
            return {"success": False, "error": f"Download is limited to {root}"}
        if not path.is_file():
            return {"success": False, "error": "Not a file"}
        if path.stat().st_size > 50 * 1024 * 1024:
            return {"success": False, "error": "Download limited to 50 MiB"}
        return {"success": True, "path": str(path), "name": path.name, "data_b64": base64.b64encode(path.read_bytes()).decode(), "size": path.stat().st_size}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


async def _upload_file(params: Dict[str, Any]) -> Dict[str, Any]:
    try:
        path = Path(str(params.get("path", ""))).expanduser().resolve()
        root = _write_root()
        if not _under_root(path, root):
            return {"success": False, "error": f"Upload is limited to {root}"}
        data = base64.b64decode(str(params.get("data_b64", "")), validate=True)
        if len(data) > 50 * 1024 * 1024:
            return {"success": False, "error": "Upload limited to 50 MiB"}
        root.mkdir(parents=True, exist_ok=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return {"success": True, "path": str(path), "name": path.name, "size": len(data), "action": "upload"}
    except Exception as exc:
        return {"success": False, "error": str(exc)}


async def _list_dir(dir_path: Path, recursive: bool, max_depth: int, current_depth: int, include_hidden: bool, visited: set, max_entries: int) -> List[Dict[str, Any]]:
    entries = []
    try:
        try:
            directory_key = (dir_path.stat().st_dev, dir_path.stat().st_ino)
            if directory_key in visited:
                return entries
            visited.add(directory_key)
        except OSError:
            pass
        skip_virtual = dir_path == Path("/") and recursive and {"proc", "sys", "dev", "run"}
        items = []
        truncated = False
        for item in dir_path.iterdir():
            if skip_virtual and item.name in skip_virtual:
                continue
            if len(items) >= max_entries:
                truncated = True
                break
            items.append(item)
        for item in sorted(items, key=lambda x: (not x.is_dir(), x.name.lower())):
            # Skip hidden unless requested
            if not include_hidden and item.name.startswith("."):
                continue

            try:
                st = item.stat()
                entry = {
                    "name": item.name,
                    "path": str(item),
                    "type": "directory" if item.is_dir() else "file",
                    "size": st.st_size if item.is_file() else 0,
                    "modified": st.st_mtime,
                    "permissions": oct(st.st_mode & 0o777),
                    "is_hidden": item.name.startswith("."),
                }

                # Add owner info (Unix)
                if hasattr(st, 'st_uid'):
                    entry["uid"] = st.st_uid
                    entry["gid"] = st.st_gid

                # Windows attributes
                if platform.system().lower() == "windows":
                    try:
                        import ctypes
                        attrs = ctypes.windll.kernel32.GetFileAttributesW(str(item))
                        entry["attributes"] = attrs
                    except Exception:
                        pass

                # Recursive for directories
                if recursive and item.is_dir() and not item.is_symlink() and current_depth < max_depth:
                    entry["children"] = await _list_dir(item, recursive, max_depth, current_depth + 1, include_hidden, visited, max_entries)

                entries.append(entry)
            except (PermissionError, OSError):
                # Skip unreadable entries
                entries.append({
                    "name": item.name,
                    "path": str(item),
                    "type": "unknown",
                    "error": "Permission denied"
                })
    except PermissionError:
        return [{"name": dir_path.name or str(dir_path), "path": str(dir_path), "type": "directory", "error": "Permission denied"}]
    if truncated:
        entries.append({"name": "…", "path": str(dir_path), "type": "notice", "error": f"Entry limit reached ({max_entries})"})
    return entries


async def get_tree(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Alias for run with recursive=True."""
    params = params or {}
    params["recursive"] = True
    return await run(params)
