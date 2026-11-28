"""Minimal signed remote-module loader used by the standalone agent."""

import base64
import hashlib
import importlib.util
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import aiohttp
except ImportError:  # pragma: no cover
    aiohttp = None


@dataclass
class ModuleManifest:
    name: str
    version: str
    description: str = ""
    author: str = ""
    platform: str = "any"
    entry_point: str = "run"
    dependencies: List[str] = field(default_factory=list)
    min_protocol_version: int = 2
    checksum_sha256: str = ""
    size_bytes: int = 0
    signed_at: float = 0
    signature: str = ""

    def canonical(self) -> bytes:
        data = self.__dict__.copy()
        data.pop("signature", None)
        return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        fields = {k: data[k] for k in cls.__dataclass_fields__ if k in data}
        return cls(**fields)


class SignedModuleLoader:
    """Fetch, verify, cache and load only signed modules."""

    def __init__(self, catalog_url: str, public_key_b64: str,
                 cache_dir: Optional[str] = None, auth_token: str = ""):
        self.catalog_url = catalog_url
        self.public_key_b64 = public_key_b64
        self.cache_dir = Path(cache_dir or (Path.home() / ".c2" / "modules")).expanduser()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.auth_token = auth_token

    def _verify(self, manifest: ModuleManifest) -> bool:
        try:
            from cryptography.hazmat.primitives.asymmetric import ed25519
            key = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(self.public_key_b64))
            key.verify(base64.b64decode(manifest.signature), manifest.canonical())
            return True
        except Exception:
            return False

    async def _get(self, url: str):
        if aiohttp is None:
            raise RuntimeError("aiohttp not installed")
        headers = {"Authorization": f"Bearer {self.auth_token}"} if self.auth_token else {}
        session = aiohttp.ClientSession()
        response = await session.get(url, headers=headers, timeout=60)
        return session, response

    async def load(self, name: str):
        if not re.fullmatch(r"[A-Za-z0-9_]+", name):
            raise ValueError("invalid module name")
        session, response = await self._get(self.catalog_url)
        try:
            if response.status != 200:
                raise RuntimeError(f"catalog HTTP {response.status}")
            data = await response.json()
        finally:
            if hasattr(response, "release"):
                response.release()
            close = getattr(session, "close", None)
            if close:
                result = close()
                if hasattr(result, "__await__"):
                    await result

        raw = data.get("modules", {}).get(name)
        if not raw:
            raise RuntimeError(f"module {name} not found in catalog")
        manifest = ModuleManifest.from_dict(raw)
        if not self._verify(manifest):
            raise RuntimeError("module manifest signature verification failed")

        base = self.catalog_url.rsplit("/", 1)[0]
        session, response = await self._get(f"{base}/modules/{name}-{manifest.version}.py")
        try:
            if response.status != 200:
                raise RuntimeError(f"module HTTP {response.status}")
            content = await response.read()
        finally:
            if hasattr(response, "release"):
                response.release()
            close = getattr(session, "close", None)
            if close:
                result = close()
                if hasattr(result, "__await__"):
                    await result

        if manifest.size_bytes and len(content) != manifest.size_bytes:
            raise RuntimeError("module size mismatch")
        digest = hashlib.sha256(content).hexdigest()
        if digest != manifest.checksum_sha256:
            raise RuntimeError("module checksum mismatch")

        target = self.cache_dir / f"{name}.py"
        fd, temp_name = tempfile.mkstemp(prefix=f".{name}.", suffix=".py", dir=self.cache_dir)
        os.close(fd)
        temp = Path(temp_name)
        try:
            temp.write_bytes(content)
            spec = importlib.util.spec_from_file_location(f"agent_remote_{name}", temp)
            if not spec or not spec.loader:
                raise RuntimeError("module loader unavailable")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if not hasattr(module, manifest.entry_point):
                raise RuntimeError("module entry point missing")
            os.replace(temp, target)
            return module
        except Exception:
            temp.unlink(missing_ok=True)
            raise
