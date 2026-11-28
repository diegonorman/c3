"""
Module Signature Verification - Ed25519 anti-tampering for dynamic modules.
Embeds public key in agent; builder signs modules; agent verifies before load.
"""
import base64
import hashlib
import os
import shutil
import sys
from pathlib import Path
from typing import Dict, Any, Optional


# Agent-embedded public key (base64). REPLACE with your generated key.
# Generate: python3 -c "from cryptography.hazmat.primitives.asymmetric import ed25519; k=ed25519.Ed25519PrivateKey.generate(); print('PRIV:', base64.b64encode(k.private_bytes_raw()).decode()); print('PUB:', base64.b64encode(k.public_key().public_bytes_raw()).decode())"
AGENT_EMBEDDED_PUBKEY_B64 = os.environ.get("AGENT_MODULE_PUBKEY", "")  # Set via env or replace here


class ModuleVerifier:
    """Verify module signatures before loading."""

    def __init__(self, pubkey_b64: str = None):
        self.pubkey_b64 = pubkey_b64 or AGENT_EMBEDDED_PUBKEY_B64
        self._pubkey = None

    def _load_pubkey(self):
        if self._pubkey is None:
            try:
                from cryptography.hazmat.primitives.asymmetric import ed25519
                if not self.pubkey_b64:
                    raise ValueError("No public key configured")
                pubkey_bytes = base64.b64decode(self.pubkey_b64)
                if len(pubkey_bytes) != 32:
                    raise ValueError(f"Invalid Ed25519 pubkey length: {len(pubkey_bytes)} (expected 32)")
                self._pubkey = ed25519.Ed25519PublicKey.from_public_bytes(pubkey_bytes)
            except Exception as e:
                raise RuntimeError(f"Failed to load module verification key: {e}")
        return self._pubkey

    def verify_module(self, module_path: Path, signature_path: Path = None) -> Dict[str, Any]:
        """Verify a module file against its .sig file."""
        try:
            pubkey = self._load_pubkey()
        except Exception as e:
            return {"success": False, "error": f"Key load failed: {e}", "bypass": False}

        if signature_path is None:
            signature_path = module_path.with_suffix(module_path.suffix + ".sig")

        if not module_path.exists():
            return {"success": False, "error": f"Module not found: {module_path}", "bypass": False}
        if not signature_path.exists():
            return {"success": False, "error": f"Signature not found: {signature_path}", "bypass": False}

        try:
            module_data = module_path.read_bytes()
            signature = signature_path.read_bytes()

            # Verify Ed25519 signature
            pubkey.verify(signature, module_data)
            return {"success": True, "module": module_path.name, "verified": True}
        except Exception as e:
            return {"success": False, "error": f"Signature verification failed: {e}", "bypass": False}

    def verify_module_data(self, module_data: bytes, signature_b64: str) -> Dict[str, Any]:
        """Verify raw module bytes against base64 signature."""
        try:
            pubkey = self._load_pubkey()
            signature = base64.b64decode(signature_b64)
            pubkey.verify(signature, module_data)
            return {"success": True, "verified": True}
        except Exception as e:
            return {"success": False, "error": f"Verification failed: {e}", "bypass": False}


def sign_module(module_path: Path, privkey_b64: str) -> Dict[str, Any]:
    """Sign a module file (run on builder machine, not agent)."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError:
        return {"success": False, "error": "cryptography not installed"}

    try:
        privkey_bytes = base64.b64decode(privkey_b64)
        if len(privkey_bytes) != 32:
            return {"success": False, "error": "Invalid Ed25519 private key length"}

        privkey = ed25519.Ed25519PrivateKey.from_private_bytes(privkey_bytes)
        module_data = module_path.read_bytes()
        signature = privkey.sign(module_data)

        sig_path = module_path.with_suffix(module_path.suffix + ".sig")
        sig_path.write_bytes(signature)

        return {
            "success": True,
            "module": module_path.name,
            "signature": sig_path.name,
            "signature_b64": base64.b64encode(signature).decode()
        }
    except Exception as e:
        return {"success": False, "error": str(e)}


def verify_and_load_module(module_name: str, modules_dir: Path, verifier: ModuleVerifier = None) -> Dict[str, Any]:
    """Verify and import a module (used by agent main loop)."""
    if verifier is None:
        verifier = ModuleVerifier()

    module_path = modules_dir / f"{module_name}.py"
    result = verifier.verify_module(module_path)
    if not result.get("success"):
        return result

    # Import the verified module
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location(module_name, module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return {"success": True, "module": module, "module_name": module_name, "verified": True}
    except Exception as e:
        return {"success": False, "error": f"Module import failed: {e}", "verified": True}


# ==================== BUILDER HELPER ====================

def build_signed_modules(modules_dir: Path, privkey_b64: str, output_dir: Path = None) -> Dict[str, Any]:
    """Sign all .py modules in directory (run on builder)."""
    if output_dir is None:
        output_dir = modules_dir

    output_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for module_path in modules_dir.glob("*.py"):
        if module_path.name.startswith("__") or module_path.name == "signer.py":
            continue
        result = sign_module(module_path, privkey_b64)
        if result.get("success"):
            # Copy module + .sig to output
            shutil.copy2(module_path, output_dir / module_path.name)
            sig_path = module_path.with_suffix(module_path.suffix + ".sig")
            shutil.copy2(sig_path, output_dir / sig_path.name)
            results.append(result)
        else:
            results.append(result)

    return {"success": True, "signed": len([r for r in results if r.get("success")]), "results": results}


# ==================== AGENT INTEGRATION ====================

def get_agent_verifier() -> ModuleVerifier:
    """Get verifier with agent-embedded public key."""
    return ModuleVerifier()


# Usage in agent/main.py:
# from agent.modules.module_signer import get_agent_verifier, verify_and_load_module
#
# async def _handle_module_load(self, message):
#     module_name = message.get("module")
#     verifier = get_agent_verifier()
#     result = verify_and_load_module(module_name, Path(__file__).parent / "modules", verifier)
#     if not result.get("success"):
#         await self._send_response(cmd_id, {"error": f"Module verification failed: {result['error']}"})
#         return
#     # Module verified and loaded
#     module = result["module"]
#     # ... call module.run(params)