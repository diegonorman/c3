"""Tests for signed module catalog generation."""

import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).parents[1]))

from build_module_catalog import build_catalog
from agent.modules.marketplace_engine import ModuleCatalog, ModuleSigner


def test_catalog_contains_signed_hashes(tmp_path: Path):
    source = tmp_path / "source"
    output = tmp_path / "dist"
    source.mkdir()
    (source / "example.py").write_text("def run(params=None):\n    return {'success': True}\n")
    private = ed25519.Ed25519PrivateKey.generate()
    private_b64 = __import__("base64").b64encode(private.private_bytes_raw()).decode()

    result = build_catalog(source, output, "1.0.0", private_b64)
    data = json.loads(Path(result["catalog"]).read_text())
    catalog = ModuleCatalog.from_dict(data)
    signer = ModuleSigner(public_key_b64=result["public_key_b64"])

    assert signer.verify_catalog(catalog)
    assert signer.verify_manifest(catalog.modules["example"])
    assert (output / "modules" / "example-1.0.0.py").is_file()
