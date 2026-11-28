#!/usr/bin/env python3
"""Build a signed module catalog for the payload server.

The private Ed25519 key is supplied explicitly at build time and is never
written to the generated catalog or copied to an agent.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path

from agent.modules.marketplace_engine import ModuleCatalog, ModuleManifest, ModuleSigner


def build_catalog(source_dir: Path, output_dir: Path, version: str,
                  private_key_b64: str, platform: str = "any") -> dict:
    source_dir = source_dir.resolve()
    output_dir = output_dir.resolve()
    modules_dir = output_dir / "modules"
    modules_dir.mkdir(parents=True, exist_ok=True)
    signer = ModuleSigner(private_key_b64=private_key_b64)
    catalog = ModuleCatalog()

    for source in sorted(source_dir.glob("*.py")):
        if source.name.startswith("__"):
            continue
        name = source.stem
        content = source.read_bytes()
        artifact_name = f"{name}-{version}.py"
        artifact = modules_dir / artifact_name
        artifact.write_bytes(content)
        manifest = ModuleManifest(
            name=name,
            version=version,
            description=f"C2 agent module: {name}",
            author="c2",
            platform=platform,
            entry_point="run",
            min_protocol_version=2,
            checksum_sha256=hashlib.sha256(content).hexdigest(),
            size_bytes=len(content),
        )
        manifest.signature = signer.sign_manifest(manifest)
        catalog.modules[name] = manifest

    catalog.signature = signer.sign_catalog(catalog)
    catalog_path = output_dir / "module-catalog.json"
    catalog_path.write_text(json.dumps(catalog.to_dict(), sort_keys=True, indent=2) + "\n")
    return {"catalog": str(catalog_path), "modules": len(catalog.modules), "public_key_b64": signer.get_public_key_b64()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path("agent/modules"))
    parser.add_argument("--output", type=Path, default=Path("dist"))
    parser.add_argument("--version", required=True)
    parser.add_argument(
        "--private-key-b64",
        default=os.environ.get("MODULE_CATALOG_PRIVATE_KEY_B64", ""),
        help="Ed25519 private key; prefer MODULE_CATALOG_PRIVATE_KEY_B64",
    )
    parser.add_argument("--platform", default="any", choices=["any", "linux", "windows"])
    args = parser.parse_args()
    if not args.private_key_b64:
        parser.error("provide --private-key-b64 or MODULE_CATALOG_PRIVATE_KEY_B64")
    result = build_catalog(args.source, args.output, args.version, args.private_key_b64, args.platform)
    print(f"catalog={result['catalog']}")
    print(f"modules={result['modules']}")
    print(f"public_key_b64={result['public_key_b64']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
