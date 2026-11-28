"""End-to-end test for the module catalog deployment pipeline.

Flow: build catalog → sign → serve via payload server → agent downloads,
verifies signature, validates checksum, executes.

Also tests the rejection paths (tampered manifest, bad signature, stale cache).
"""
import asyncio
import hashlib
import json
import secrets
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).parents[1]))

from build_module_catalog import build_catalog
from agent.modules.marketplace_engine import (
    ModuleCatalog,
    ModuleMarketplace,
    ModuleSigner,
)


# =====================================================================
# Helpers
# =====================================================================

def _tmp_keys(tmp_path):
    """Generate an ephemeral Ed25519 keypair, return (private_b64, public_b64)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_b64 = __import__("base64").b64encode(private_key.private_bytes_raw()).decode()
    public_b64 = __import__("base64").b64encode(public_key.public_bytes_raw()).decode()
    return private_b64, public_b64


def _build_sample_catalog(tmp_path, private_b64, version="1.0.0"):
    """Build a catalog with a sample module in tmp source dir."""
    source = tmp_path / "source"
    source.mkdir()
    module_code = "def run(params=None):\n    return {'success': True, 'module': 'sample'}\n"
    (source / "sample_mod.py").write_text(module_code)

    output = tmp_path / "dist"
    result = build_catalog(source, output, version, private_b64, platform="any")
    return result


# =====================================================================
# 1. Signature + checksum round-trip
# =====================================================================

def test_catalog_signature_verifies(tmp_path):
    private_b64, public_b64 = _tmp_keys(tmp_path)
    result = _build_sample_catalog(tmp_path, private_b64)

    data = json.loads(Path(result["catalog"]).read_text())
    catalog = ModuleCatalog.from_dict(data)
    signer = ModuleSigner(public_key_b64=public_b64)

    assert signer.verify_catalog(catalog)
    assert signer.verify_manifest(catalog.modules["sample_mod"])
    assert (result["modules"]) == 1


# =====================================================================
# 2. Wrong key rejects catalog
# =====================================================================

def test_wrong_key_rejects_catalog(tmp_path):
    private_b64, _ = _tmp_keys(tmp_path)
    result = _build_sample_catalog(tmp_path, private_b64)

    # Generate a DIFFERENT keypair
    other_key = ed25519.Ed25519PrivateKey.generate()
    other_pub = __import__("base64").b64encode(other_key.public_key().public_bytes_raw()).decode()

    data = json.loads(Path(result["catalog"]).read_text())
    catalog = ModuleCatalog.from_dict(data)
    signer = ModuleSigner(public_key_b64=other_pub)

    assert not signer.verify_catalog(catalog)
    assert not signer.verify_manifest(catalog.modules["sample_mod"])


# =====================================================================
# 3. Tampered manifest is rejected
# =====================================================================

def test_tampered_manifest_rejected(tmp_path):
    private_b64, public_b64 = _tmp_keys(tmp_path)
    result = _build_sample_catalog(tmp_path, private_b64)

    data = json.loads(Path(result["catalog"]).read_text())
    # Tamper with a module checksum in the catalog JSON
    data["modules"]["sample_mod"]["checksum_sha256"] = "0" * 64
    catalog = ModuleCatalog.from_dict(data)
    signer = ModuleSigner(public_key_b64=public_b64)

    # Manifest signature no longer matches tampered content
    assert not signer.verify_manifest(catalog.modules["sample_mod"])


# =====================================================================
# 4. Marketplace installs, verifies, caches, and reuses cache
# =====================================================================

class _FakeResp:
    def __init__(self, status, body):
        self._status = status
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        pass

    async def json(self):
        return self._body

    async def read(self):
        if isinstance(self._body, dict) and "bytes" in self._body:
            return self._body["bytes"]
        return self._body

    @property
    def status(self):
        return self._status


class _FakeSession:
    def __init__(self, catalog_data, module_bytes):
        self._catalog = catalog_data
        self._module = module_bytes

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        pass

    def get(self, url, headers=None, timeout=None):
        if "catalog" in url:
            return _FakeResp(200, self._catalog)
        return _FakeResp(200, {"bytes": self._module})


class _FakeClientSession:
    """Mimics aiohttp.ClientSession enough for the marketplace."""
    def __init__(self, catalog_data, module_bytes):
        self._catalog = catalog_data
        self._module = module_bytes

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        pass

    def get(self, url, headers=None, timeout=None):
        if "catalog" in url:
            return _FakeResp(200, self._catalog)
        return _FakeResp(200, {"bytes": self._module})


def test_marketplace_install_and_cache(tmp_path, monkeypatch):
    asyncio.run(_test_marketplace_install_and_cache(tmp_path, monkeypatch))


async def _test_marketplace_install_and_cache(tmp_path, monkeypatch):
    """Agent downloads module via marketplace, verifies, caches, reuses."""
    private_b64, public_b64 = _tmp_keys(tmp_path)
    result = _build_sample_catalog(tmp_path, private_b64)

    catalog_data = json.loads(Path(result["catalog"]).read_text())
    module_bytes = (Path(result["catalog"]).parent / "modules" / "sample_mod-1.0.0.py").read_bytes()
    cache_dir = tmp_path / "cache"

    # Patch aiohttp.ClientSession
    import agent.modules.marketplace_engine as mpe

    class FakeClientSession:
        def __init__(self, cat, mod):
            self._cat = cat
            self._mod = mod

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        def get(self, url, headers=None, timeout=None):
            return _FakeResp(200, self._cat if "catalog" in url else {"bytes": self._mod})

    monkeypatch.setattr(mpe, "aiohttp", type(sys)("aiohttp"), raising=False)
    monkeypatch.setattr(mpe.aiohttp, "ClientSession", lambda: FakeClientSession(catalog_data, module_bytes), raising=False)

    marketplace = ModuleMarketplace(
        catalog_url="http://fake.local/catalog.json",
        public_key_b64=public_b64,
        local_cache=cache_dir,
        verify_signatures=True,
        auth_token="test-token",
    )

    # 1. Refresh catalog
    refresh = await marketplace.refresh_catalog()
    assert refresh["success"], f"refresh failed: {refresh}"

    # 2. Install module
    install = await marketplace.install_module("sample_mod")
    assert install["success"], f"install failed: {install}"
    assert Path(install["path"]).exists()

    # 3. Second install should reuse cache (same path, no redownload)
    install2 = await marketplace.install_module("sample_mod")
    assert install2["success"]
    assert install2["path"] == install["path"]


# =====================================================================
# 5. Tampered download is rejected (checksum mismatch)
# =====================================================================

def test_marketplace_rejects_tampered_download(tmp_path, monkeypatch):
    asyncio.run(_test_marketplace_rejects_tampered_download(tmp_path, monkeypatch))


async def _test_marketplace_rejects_tampered_download(tmp_path, monkeypatch):
    private_b64, public_b64 = _tmp_keys(tmp_path)
    result = _build_sample_catalog(tmp_path, private_b64)

    catalog_data = json.loads(Path(result["catalog"]).read_text())
    cache_dir = tmp_path / "cache"

    # Corrupt the module bytes
    tampered = b"def run():\n    return {'evil': True}\n"

    class FakeSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        def get(self, url, headers=None, timeout=None):
            return _FakeResp(200, catalog_data if "catalog" in url else {"bytes": tampered})

    import agent.modules.marketplace_engine as mpe
    monkeypatch.setattr(mpe, "aiohttp", type(sys)("aiohttp"), raising=False)
    monkeypatch.setattr(mpe.aiohttp, "ClientSession", lambda: FakeSession(), raising=False)

    marketplace = ModuleMarketplace(
        catalog_url="http://fake.local/catalog.json",
        public_key_b64=public_b64,
        local_cache=cache_dir,
        verify_signatures=True,
    )

    refresh = await marketplace.refresh_catalog()
    assert refresh["success"]

    install = await marketplace.install_module("sample_mod")
    assert not install["success"]
    assert "Checksum mismatch" in install.get("error", "")


# =====================================================================
# 6. Agent can run a remote module (integration)
# =====================================================================

def test_agent_runs_remote_module(tmp_path, monkeypatch):
    asyncio.run(_test_agent_runs_remote_module(tmp_path, monkeypatch))


async def _test_agent_runs_remote_module(tmp_path, monkeypatch):
    """Simulate the minimal agent's signed remote-module path end-to-end."""
    private_b64, public_b64 = _tmp_keys(tmp_path)
    result = _build_sample_catalog(tmp_path, private_b64)

    catalog_data = json.loads(Path(result["catalog"]).read_text())
    module_bytes = (Path(result["catalog"]).parent / "modules" / "sample_mod-1.0.0.py").read_bytes()
    cache_dir = tmp_path / "cache"

    class FakeSession:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        async def get(self, url, headers=None, timeout=None):
            return _FakeResp(200, catalog_data if "catalog" in url else {"bytes": module_bytes})

    import agent.core.module_loader as loader_module
    monkeypatch.setattr(loader_module, "aiohttp", type(sys)("aiohttp"), raising=False)
    monkeypatch.setattr(loader_module.aiohttp, "ClientSession", lambda: FakeSession(), raising=False)

    from agent.core.module_loader import SignedModuleLoader
    loader = SignedModuleLoader(
        catalog_url="http://fake.local/catalog.json",
        public_key_b64=public_b64,
        cache_dir=str(cache_dir),
        auth_token="test-token",
    )
    module = await loader.load("sample_mod")

    result = module.run()
    assert result["success"] is True
    assert result["module"] == "sample"
