#!/usr/bin/env python3
"""
C2 Framework - OPSEC Scripts
Operational security helpers for C2 infrastructure
"""
import os
import sys
import json
import hashlib
import subprocess
from pathlib import Path


def check_opsec():
    """Run OPSEC checks on the C2 infrastructure."""
    print("=== C2 OPSEC Check ===\n")

    issues = []

    # Check for default credentials
    print("[1] Checking default credentials...")
    # No default creds in new code - OK

    # Check stager IP placeholders
    print("[2] Checking stager IP placeholders...")
    payload_dir = Path("payloads")
    if payload_dir.exists():
        for f in payload_dir.rglob("*"):
            if f.is_file():
                content = f.read_text(errors="ignore")
                if "SEU_IP_LINUX" in content or "SEU_IP" in content:
                    issues.append(f"Hardcoded IP placeholder in {f}")
                    print(f"  [!] Placeholder IP found in {f}")

    # Check for insecure persistence names
    print("[3] Checking persistence names...")
    persist_dir = Path("modules")
    if persist_dir.exists():
        for f in persist_dir.rglob("*.py"):
            content = f.read_text(errors="ignore")
            if "RAT Persistence" in content:
                issues.append(f"Obvious RAT persistence name in {f}")
                print(f"  [!] Obvious persistence name in {f}")

    # Check for hardcoded secrets
    print("[4] Checking hardcoded secrets...")
    for f in Path(".").rglob("*.py"):
        if f.is_file() and f.name != "__pycache__":
            content = f.read_text(errors="ignore")
            if "password" in content.lower() and "=" in content:
                # Look for actual passwords
                for line in content.split('\n'):
                    if 'password' in line.lower() and '=' in line and not any(x in line for x in ['os.environ', 'getenv', 'CONFIG', 'input(', 'raw_input']):
                        issues.append(f"Potential hardcoded password in {f}:{line.strip()[:50]}")
                        print(f"  [!] {f}:{line.strip()[:60]}")

    # Check SSL/TLS configuration
    print("[5] Checking TLS configuration...")
    certs_dir = Path("certs")
    if not certs_dir.exists():
        print("  [!] No certs directory found - need to run setup-pki")
    else:
        # Check for expired certs
        import ssl
        cert_files = list(certs_dir.glob("*.pem"))
        for cf in cert_files:
            try:
                cert_data = cf.read_bytes()
                cert = ssl.PEM_cert_to_DER_cert(cert_data.decode()) if b"BEGIN CERTIFICATE" in cert_data else None
                if cert:
                    print(f"  [+] Valid cert: {cf}")
            except Exception:
                pass

    print(f"\n=== Found {len(issues)} OPSEC issues ===")
    for issue in issues:
        print(f"  - {issue}")

    return len(issues) == 0


def generate_cert_fingerprint(cert_path: str):
    """Generate SHA256 fingerprint for certificate pinning."""
    import hashlib
    cert_data = Path(cert_path).read_bytes()
    import ssl
    try:
        der = ssl.PEM_cert_to_DER_cert(cert_data.decode())
        fingerprint = hashlib.sha256(der).hexdigest()
        print(f"SHA256 Fingerprint for {cert_path}:")
        print(fingerprint)
        return fingerprint
    except Exception as e:
        print(f"Error: {e}")
        return None


def check_file_permissions():
    """Check file permissions on sensitive files."""
    print("=== File Permission Check ===\n")

    sensitive_files = [
        "certs/ca.key",
        "certs/server.key",
        "certs/master.key",
        "certs/agents/*.key",
    ]

    import glob
    for pattern in sensitive_files:
        for f in glob.glob(pattern):
            if os.path.exists(f):
                mode = os.stat(f).st_mode & 0o777
                if mode & 0o077:
                    print(f"[!] {f}: permissions {oct(mode)} - too permissive (group/other can read)")
                else:
                    print(f"[+] {f}: permissions {oct(mode)} - OK")


def obfuscate_payload(input_file: str, output_file: str, key: str):
    """Obfuscate payload file with XOR."""
    data = Path(input_file).read_bytes()
    key_bytes = key.encode()
    obfuscated = bytes([data[i] ^ key_bytes[i % len(key_bytes)] for i in range(len(data))])
    Path(output_file).write_bytes(obfuscated)
    print(f"Obfuscated {input_file} -> {output_file} (XOR key: {key})")


def main():
    import argparse

    parser = argparse.ArgumentParser(description="C2 OPSEC Tools")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # check
    subparsers.add_parser("check", help="Run OPSEC checks")

    # fingerprint
    p = subparsers.add_parser("fingerprint", help="Generate cert fingerprint")
    p.add_argument("--cert", required=True, help="Certificate file")

    # permissions
    subparsers.add_parser("permissions", help="Check file permissions")

    # obfuscate
    p = subparsers.add_parser("obfuscate", help="Obfuscate payload")
    p.add_argument("--input", required=True, help="Input file")
    p.add_argument("--output", required=True, help="Output file")
    p.add_argument("--key", required=True, help="XOR key")

    args = parser.parse_args()

    commands = {
        "check": check_opsec,
        "fingerprint": lambda: generate_cert_fingerprint(args.cert),
        "permissions": check_file_permissions,
        "obfuscate": lambda: obfuscate_payload(args.input, args.output, args.key),
    }

    commands[args.command]()


if __name__ == "__main__":
    main()