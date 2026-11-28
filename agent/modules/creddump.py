"""
Creddump Module — Credential extraction (DPAPI, browsers, SSH, WiFi, LSASS).
Modes:
  - audit: enumerate credential sources without extracting secrets (default)
  - extract: real extraction (requires _approved flag)
  - list_stored: show stored credentials
  - dump_lsass: create LSASS memory dump
"""
import asyncio
from typing import Any, Dict

try:
    from ._shared import ok, fail
except ImportError:
    from _shared import ok, fail
from .creddump_engine import CredentialManager, ExtractionResult


async def run(params: Dict[str, Any] = None) -> Dict[str, Any]:
    """Credential extraction actions."""
    params = params or {}
    action = str(params.get("action", "extract")).lower()

    crypto_key = params.get("_crypto_key", b"0" * 32)
    mgr = CredentialManager(crypto_key)

    if action == "extract":
        source = params.get("source", "all")
        audit_only = not params.get("_approved", False)

        if source == "all":
            result = await mgr.extract_all(audit_only=audit_only)
        elif source == "chrome":
            result = await mgr.extract_chrome(audit_only=audit_only)
        elif source == "firefox":
            result = await mgr.extract_firefox(audit_only=audit_only)
        elif source == "edge":
            result = await mgr.extract_edge(audit_only=audit_only)
        elif source == "ssh":
            result = await mgr.extract_ssh(audit_only=audit_only)
        elif source == "wifi":
            result = await mgr.extract_wifi(audit_only=audit_only)
        elif source == "lsass":
            output = params.get("output", "/tmp/lsass.dmp")
            result = await mgr.dump_lsass(output)
        else:
            return fail(f"Unknown source: {source}")

        return ok(**result) if isinstance(result, dict) and result.get("success") else fail(result.get("error", "Extraction failed"), **result)

    elif action == "browsers":
        result = await mgr.extract_all(audit_only=not params.get("_approved", False))
        return ok(**result)

    elif action == "list_stored":
        source = params.get("source")
        creds = mgr.list_stored(source)
        return ok(credentials=creds, count=len(creds))

    elif action == "dump_lsass":
        output = params.get("output", "/tmp/lsass.dmp")
        result = await mgr.dump_lsass(output)
        return ok(**result)

    return fail(f"Unknown action: {action}")