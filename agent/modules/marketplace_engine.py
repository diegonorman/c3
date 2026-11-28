"""
Protocol v3 + Module Marketplace — Streaming protocol, signed module catalog,
automatic rollback, module signing/verification pipeline.
"""
import asyncio
import base64
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable, Awaitable

from ._shared import run_cmd, ok, fail

try:
    import aiohttp
except ImportError:  # pragma: no cover - reported by marketplace operations
    aiohttp = None


# ==================== PROTOCOL v3 DEFINITIONS ====================

PROTOCOL_VERSION = 3

# Envelope v3 (extends v2 with streaming support)
ENVELOPE_V3_FIELDS = [
    "v",       # protocol version (3)
    "aid",     # agent ID
    "ts",      # timestamp
    "seq",     # sequence number
    "nonce",   # 12-byte nonce (hex)
    "ct",      # ciphertext (hex)
    "tag",     # GCM tag (hex)
    "hmac",    # HMAC-SHA256 (hex)
    "flags",   # bitflags: 0x01=streaming, 0x02=compressed, 0x04=multipart
    "chunk_id",# for streaming: chunk sequence
    "total_chunks", # for streaming: total chunks in message
]

# Module catalog schema
MODULE_CATALOG_VERSION = 1


# ==================== DATA MODELS ====================

@dataclass
class ModuleManifest:
    """Signed module manifest for marketplace."""
    name: str
    version: str
    description: str
    author: str
    platform: str                    # "linux", "windows", "any"
    entry_point: str                 # e.g., "module.run"
    dependencies: List[str] = field(default_factory=list)
    min_protocol_version: int = 3
    checksum_sha256: str = ""        # SHA256 of module file
    size_bytes: int = 0
    signed_at: float = field(default_factory=time.time)
    signature: str = ""              # Ed25519 signature of canonical JSON

    def to_canonical_json(self) -> bytes:
        """Canonical JSON for signing (excludes signature)."""
        data = {k: v for k, v in self.__dict__.items() if k != "signature"}
        return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()

    def to_dict(self) -> Dict[str, Any]:
        return self.__dict__.copy()

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModuleManifest":
        return cls(**data)


@dataclass
class ModuleCatalog:
    """Signed module catalog (marketplace index)."""
    version: int = MODULE_CATALOG_VERSION
    updated_at: float = field(default_factory=time.time)
    modules: Dict[str, ModuleManifest] = field(default_factory=dict)  # name -> manifest
    signature: str = ""              # Ed25519 signature of canonical JSON

    def to_canonical_json(self) -> bytes:
        data = {
            "version": self.version,
            "updated_at": self.updated_at,
            "modules": {name: m.to_dict() for name, m in self.modules.items()},
        }
        return json.dumps(data, separators=(",", ":"), sort_keys=True).encode()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "updated_at": self.updated_at,
            "modules": {name: m.to_dict() for name, m in self.modules.items()},
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModuleCatalog":
        catalog = cls(
            version=data.get("version", MODULE_CATALOG_VERSION),
            updated_at=data.get("updated_at", time.time()),
        )
        catalog.signature = data.get("signature", "")
        catalog.modules = {
            name: ModuleManifest.from_dict(m) for name, m in data.get("modules", {}).items()
        }
        return catalog


@dataclass
class StreamingContext:
    """Context for streaming message transfer."""
    message_id: str
    total_chunks: int
    received_chunks: Dict[int, bytes] = field(default_factory=dict)
    total_size: int = 0
    created_at: float = field(default_factory=time.time)
    callback: Optional[Callable[[bytes], Awaitable[None]]] = None


# ==================== MODULE SIGNER ====================

class ModuleSigner:
    """Ed25519 signing/verification for modules and catalog."""

    def __init__(self, private_key_b64: str = None, public_key_b64: str = None):
        self._private_key = None
        self._public_key = None
        if private_key_b64:
            self._load_private(private_key_b64)
        if public_key_b64:
            self._load_public(public_key_b64)

    def _load_private(self, b64: str):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        priv_bytes = base64.b64decode(b64)
        if len(priv_bytes) != 32:
            raise ValueError("Ed25519 private key must be 32 bytes")
        self._private_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
        self._public_key = self._private_key.public_key()

    def _load_public(self, b64: str):
        from cryptography.hazmat.primitives.asymmetric import ed25519
        pub_bytes = base64.b64decode(b64)
        if len(pub_bytes) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        self._public_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)

    def sign_manifest(self, manifest: ModuleManifest) -> str:
        """Sign a module manifest."""
        if not self._private_key:
            raise ValueError("No private key loaded")
        canonical = manifest.to_canonical_json()
        signature = self._private_key.sign(canonical)
        return base64.b64encode(signature).decode()

    def sign_catalog(self, catalog: ModuleCatalog) -> str:
        """Sign a module catalog."""
        if not self._private_key:
            raise ValueError("No private key loaded")
        canonical = catalog.to_canonical_json()
        signature = self._private_key.sign(canonical)
        return base64.b64encode(signature).decode()

    def verify_manifest(self, manifest: ModuleManifest) -> bool:
        if not self._public_key or not manifest.signature:
            return False
        try:
            canonical = manifest.to_canonical_json()
            signature = base64.b64decode(manifest.signature)
            self._public_key.verify(signature, canonical)
            return True
        except Exception:
            return False

    def verify_catalog(self, catalog: ModuleCatalog) -> bool:
        if not self._public_key or not catalog.signature:
            return False
        try:
            canonical = catalog.to_canonical_json()
            signature = base64.b64decode(catalog.signature)
            self._public_key.verify(signature, canonical)
            return True
        except Exception:
            return False

    def get_public_key_b64(self) -> str:
        if not self._public_key:
            return ""
        return base64.b64encode(self._public_key.public_bytes_raw()).decode()


# ==================== MODULE MARKETPLACE ====================

class ModuleMarketplace:
    """
    Module marketplace: catalog management, download, verification, installation.

    Usage:
        mkt = ModuleMarketplace(
            catalog_url="https://marketplace.example.com/catalog.json",
            public_key_b64="...",
            local_cache=Path("~/.c2/modules"),
        )
        await mkt.refresh_catalog()
        await mkt.install_module("screenshot", version="1.2.0")
    """

    def __init__(
        self,
        catalog_url: str,
        public_key_b64: str,
        local_cache: Path = None,
        verify_signatures: bool = True,
        auth_token: str = "",
    ):
        self.catalog_url = catalog_url
        self.public_key_b64 = public_key_b64
        self.local_cache = (local_cache or (Path.home() / ".local" / "share" / "c2" / "modules")).expanduser().resolve()
        self.local_cache.mkdir(parents=True, exist_ok=True)
        self.verify_signatures = verify_signatures
        self.auth_token = auth_token or ""

        self.signer = ModuleSigner(public_key_b64=public_key_b64)
        self.catalog: Optional[ModuleCatalog] = None
        self._installed: Dict[str, ModuleManifest] = {}  # name -> manifest

    async def refresh_catalog(self) -> Dict[str, Any]:
        """Download and verify latest catalog."""
        if aiohttp is None:
            return {"success": False, "error": "aiohttp not installed"}

        headers = {"Authorization": f"Bearer {self.auth_token}"} if self.auth_token else {}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(self.catalog_url, headers=headers, timeout=30) as resp:
                    if resp.status != 200:
                        return {"success": False, "error": f"HTTP {resp.status}"}
                    data = await resp.json()

            catalog = ModuleCatalog.from_dict(data)
            if self.verify_signatures and not self.signer.verify_catalog(catalog):
                return {"success": False, "error": "Catalog signature verification failed"}

            self.catalog = catalog
            return {"success": True, "modules": len(catalog.modules), "updated": catalog.updated_at}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def list_available(self) -> List[Dict[str, Any]]:
        """List modules from catalog."""
        if not self.catalog:
            return []
        return [m.to_dict() for m in self.catalog.modules.values()]

    def list_installed(self) -> List[Dict[str, Any]]:
        return [m.to_dict() for m in self._installed.values()]

    async def install_module(self, name: str, version: str = None) -> Dict[str, Any]:
        """Download, verify, and install a module."""
        if not self.catalog:
            return {"success": False, "error": "Catalog not loaded"}

        if name not in self.catalog.modules:
            return {"success": False, "error": f"Module {name} not in catalog"}

        manifest = self.catalog.modules[name]
        if version and manifest.version != version:
            return {"success": False, "error": f"Version {version} not available (catalog has {manifest.version})"}

        if self.verify_signatures and not self.signer.verify_manifest(manifest):
            return {"success": False, "error": "Module signature verification failed"}

        # Download module file
        module_url = f"{self.catalog_url.rsplit('/', 1)[0]}/modules/{name}-{manifest.version}.py"
        if aiohttp is None:
            return {"success": False, "error": "aiohttp not installed"}

        headers = {"Authorization": f"Bearer {self.auth_token}"} if self.auth_token else {}
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(module_url, headers=headers, timeout=60) as resp:
                    if resp.status != 200:
                        return {"success": False, "error": f"Download failed: HTTP {resp.status}"}
                    content = await resp.read()

            # Verify checksum
            if manifest.checksum_sha256:
                actual = hashlib.sha256(content).hexdigest()
                if actual != manifest.checksum_sha256:
                    return {"success": False, "error": f"Checksum mismatch: {actual} != {manifest.checksum_sha256}"}

            # Save to cache
            module_path = self.local_cache / f"{name}.py"
            temp_path = module_path.with_name(f".{module_path.stem}.tmp.py")
            temp_path.write_bytes(content)

            # Verify import works
            try:
                import importlib.util
                spec = importlib.util.spec_from_file_location(name, temp_path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                if not hasattr(module, "run"):
                    temp_path.unlink(missing_ok=True)
                    return {"success": False, "error": "Module has no run() function"}
            except Exception as e:
                temp_path.unlink(missing_ok=True)
                return {"success": False, "error": f"Module validation failed: {e}"}

            os.replace(temp_path, module_path)

            self._installed[name] = manifest
            return {"success": True, "module": name, "version": manifest.version, "path": str(module_path)}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def uninstall_module(self, name: str) -> Dict[str, Any]:
        """Remove installed module."""
        if name not in self._installed:
            return {"success": False, "error": f"Module {name} not installed"}

        module_path = self.local_cache / f"{name}.py"
        module_path.unlink(missing_ok=True)
        del self._installed[name]
        return {"success": True, "module": name}

    def get_module_path(self, name: str) -> Optional[Path]:
        if name in self._installed:
            return self.local_cache / f"{name}.py"
        return None


# ==================== PROTOCOL v3 HANDLER ====================

class ProtocolV3:
    """Protocol v3 handler: streaming, multipart, compression."""

    def __init__(self, crypto_key: bytes, hmac_key: bytes):
        from ._shared import StreamCrypto
        self.crypto = StreamCrypto(crypto_key, hmac_key)

    def encode_envelope(self, message: Dict[str, Any], flags: int = 0,
                        chunk_id: int = 0, total_chunks: int = 1) -> bytes:
        """Encode message as Protocol v3 envelope."""
        payload = json.dumps(message, separators=(",", ":")).encode()
        nonce, ciphertext, tag = self.crypto.encrypt(payload)
        seq = self.crypto._send_seq + 1
        self.crypto._send_seq = seq

        envelope = {
            "v": PROTOCOL_VERSION,
            "aid": self.crypto.agent_id,
            "ts": time.time(),
            "seq": seq,
            "nonce": nonce.hex(),
            "ct": ciphertext.hex(),
            "tag": tag.hex(),
            "hmac": self.crypto.sign(payload, seq),
            "flags": flags,
            "chunk_id": chunk_id,
            "total_chunks": total_chunks,
        }
        return json.dumps(envelope, separators=(",", ":")).encode() + b"\n"

    def decode_envelope(self, data: bytes) -> Optional[Dict[str, Any]]:
        """Decode Protocol v3 envelope."""
        try:
            envelope = json.loads(data.strip().decode())
            if envelope.get("v") != PROTOCOL_VERSION:
                return None

            seq = envelope.get("seq", 0)
            ciphertext = bytes.fromhex(envelope["ct"])
            nonce = bytes.fromhex(envelope["nonce"])
            tag = bytes.fromhex(envelope["tag"])
            hmac_sig = envelope["hmac"]

            # Decrypt first (HMAC covers plaintext)
            plaintext = self.crypto.decrypt(nonce, ciphertext, tag)
            if not self.crypto.verify(plaintext, hmac_sig, seq):
                return None

            return json.loads(plaintext.decode())
        except Exception:
            return None

    async def send_streaming(self, transport_send: Callable[[bytes], Awaitable[bool]],
                             message: Dict[str, Any], chunk_size: int = 64*1024) -> bool:
        """Send large message as streaming chunks."""
        payload = json.dumps(message, separators=(",", ":")).encode()
        total_chunks = (len(payload) + chunk_size - 1) // chunk_size
        message_id = hashlib.sha256(payload).hexdigest()[:16]

        for i in range(total_chunks):
            start = i * chunk_size
            end = min(start + chunk_size, len(payload))
            chunk = payload[start:end]

            flags = 0x01  # streaming flag
            if i == total_chunks - 1:
                flags |= 0x04  # last chunk

            envelope_data = self.encode_envelope(
                {"chunk_id": i, "total_chunks": total_chunks, "message_id": message_id, "data": chunk.hex()},
                flags=flags,
                chunk_id=i,
                total_chunks=total_chunks,
            )

            if not await transport_send(envelope_data):
                return False

        return True

    async def receive_streaming(self, transport_recv: Callable[[], Awaitable[Optional[bytes]]],
                                on_complete: Callable[[Dict[str, Any]], Awaitable[None]]) -> bool:
        """Receive streaming chunks and reassemble."""
        contexts: Dict[str, StreamingContext] = {}

        while True:
            data = await transport_recv()
            if not data:
                return False

            envelope = self.decode_envelope(data)
            if not envelope:
                continue

            # Check if streaming
            flags = envelope.get("flags", 0)
            if not (flags & 0x01):
                # Regular message, deliver directly
                await on_complete(envelope)
                continue

            message_id = envelope.get("message_id", "")
            chunk_id = envelope.get("chunk_id", 0)
            total_chunks = envelope.get("total_chunks", 1)

            if message_id not in contexts:
                contexts[message_id] = StreamingContext(
                    message_id=message_id,
                    total_chunks=total_chunks,
                )

            ctx = contexts[message_id]
            # Decode chunk data
            chunk_data = bytes.fromhex(envelope.get("data", ""))
            ctx.received_chunks[chunk_id] = chunk_data

            # Check if complete
            if len(ctx.received_chunks) == total_chunks:
                # Reassemble
                chunks = [ctx.received_chunks[i] for i in range(total_chunks)]
                reassembled = b"".join(chunks)
                try:
                    message = json.loads(reassembled.decode())
                    await on_complete(message)
                except Exception:
                    pass
                del contexts[message_id]

            # Last chunk flag
            if flags & 0x04:
                pass  # Handled above

        return True


# ==================== AUTO-ROLLBACK ====================

class AutoRollback:
    """Automatic rollback on module installation failure."""

    def __init__(self, backup_dir: Path = None):
        self.backup_dir = (backup_dir or (Path.home() / ".local" / "share" / "c2" / "module_backups")).expanduser().resolve()
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self._snapshots: Dict[str, Path] = {}

    def snapshot(self, module_path: Path) -> Optional[Path]:
        """Create backup of module before update."""
        if not module_path.exists():
            return None
        timestamp = int(time.time())
        backup_path = self.backup_dir / f"{module_path.stem}_{timestamp}.py"
        shutil.copy2(module_path, backup_path)
        self._snapshots[module_path.stem] = backup_path
        return backup_path

    def rollback(self, module_name: str) -> bool:
        """Restore module from backup."""
        backup = self._snapshots.get(module_name)
        if not backup or not backup.exists():
            return False
        target = Path(f"agent/modules/{module_name}.py")
        if target.exists():
            target.unlink()
        shutil.copy2(backup, target)
        return True

    def cleanup_old(self, max_age_days: int = 30):
        """Remove old backups."""
        cutoff = time.time() - (max_age_days * 86400)
        for backup in self.backup_dir.glob("*.py"):
            try:
                if backup.stat().st_mtime < cutoff:
                    backup.unlink()
            except Exception:
                pass


# ==================== HIGH-LEVEL HELPER ====================

async def marketplace_operation(
    action: str,
    crypto_key: bytes,
    hmac_key: bytes,
    **kwargs
) -> Dict[str, Any]:
    """One-liner marketplace operations."""
    if action == "refresh":
        mkt = ModuleMarketplace(
            catalog_url=kwargs["catalog_url"],
            public_key_b64=kwargs["public_key_b64"],
            local_cache=kwargs.get("local_cache"),
        )
        return await mkt.refresh_catalog()
    elif action == "install":
        mkt = ModuleMarketplace(
            catalog_url=kwargs["catalog_url"],
            public_key_b64=kwargs["public_key_b64"],
            local_cache=kwargs.get("local_cache"),
        )
        await mkt.refresh_catalog()
        return await mkt.install_module(kwargs["name"], kwargs.get("version"))
    elif action == "list":
        mkt = ModuleMarketplace(
            catalog_url=kwargs["catalog_url"],
            public_key_b64=kwargs["public_key_b64"],
            local_cache=kwargs.get("local_cache"),
        )
        await mkt.refresh_catalog()
        return {"success": True, "modules": mkt.list_available()}
    elif action == "protocol_send":
        proto = ProtocolV3(crypto_key, hmac_key)
        data = proto.encode_envelope(kwargs["message"])
        return {"success": True, "data_b64": base64.b64encode(data).decode()}
    elif action == "protocol_recv":
        proto = ProtocolV3(crypto_key, hmac_key)
        data = base64.b64decode(kwargs["data_b64"])
        msg = proto.decode_envelope(data)
        return {"success": True, "message": msg} if msg else {"success": False, "error": "Invalid envelope"}
    elif action == "stream_send":
        proto = ProtocolV3(crypto_key, hmac_key)
        async def dummy_send(data): return True
        return {"success": await proto.send_streaming(dummy_send, kwargs["message"])}
    return {"success": False, "error": f"Unknown action: {action}"}
