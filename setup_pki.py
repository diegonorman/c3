#!/usr/bin/env python3
"""
C2 Framework - PKI Setup
Generates CA, server certificates, and agent certificates.
Uses crypto.py as the single source of truth for certificate generation.
"""
import argparse
import sys
from pathlib import Path

from crypto import CryptoManager, verify_pki


def main():
    parser = argparse.ArgumentParser(description="C2 Framework PKI Setup")
    parser.add_argument("--output", "-o", default="certs", help="Output directory")
    parser.add_argument("--hostname", default="c2-server", help="Server hostname (IP or DNS)")
    parser.add_argument("--agents", "-n", type=int, default=10, help="Number of agent certs")
    parser.add_argument("--password", "-p", help="Private key password")
    parser.add_argument("--no-password", action="store_true", help="Don't encrypt private keys")
    parser.add_argument("--verify-only", action="store_true", help="Only verify existing PKI, don't generate")
    parser.add_argument("--force", action="store_true", help="Regenerate an existing PKI (invalidates current agents)")
    args = parser.parse_args()

    output_dir = Path(args.output)
    output_dir.mkdir(exist_ok=True)
    agents_dir = output_dir / "agents"
    agents_dir.mkdir(exist_ok=True)

    password = args.password.encode() if args.password else None
    if args.no_password:
        password = None

    crypto = CryptoManager(str(output_dir))

    required = [
        output_dir / "ca.pem", output_dir / "server.pem", output_dir / "server.key",
        output_dir / "server_fingerprint.txt",
    ]
    has_existing_pki = all(path.is_file() for path in required)
    if has_existing_pki and not args.force and not args.verify_only:
        print("[+] Existing PKI found; validating instead of replacing it...")
        ok, warnings = verify_pki(str(output_dir), hostname=args.hostname)
        for warning in warnings:
            print(f"  {'✗' if not ok else '⚠'} {warning}")
        if ok:
            print("[+] Existing PKI is valid and was preserved")
            return 0
        print("[!] Existing PKI is invalid or has a different hostname")
        print("    Use --force only for an intentional PKI rotation")
        return 1

    if args.verify_only:
        print("[+] Verifying existing PKI...")
        ok, warnings = verify_pki(str(output_dir), hostname=args.hostname)
        if warnings:
            for w in warnings:
                print(f"  {'✗' if 'FALTA' in w or 'MISMATCH' in w or 'EXPIRAD' in w or 'Assinatura' in w else '⚠'} {w}")
        if ok:
            print("\n[+] PKI validation PASSED")
            return 0
        else:
            print("\n[!] PKI validation FAILED")
            return 1

    # Generate CA
    print("[+] Generating CA...")
    ca_key, ca_cert = crypto.generate_ca()
    crypto.save_cert_key(ca_cert, ca_key, str(output_dir / "ca.pem"), str(output_dir / "ca.key"), password)
    print(f"    CA cert: {output_dir / 'ca.pem'}")
    print(f"    CA key:  {output_dir / 'ca.key'}")

    # Generate server cert
    print("[+] Generating server certificate...")
    server_key, server_cert = crypto.generate_server_cert(ca_key, ca_cert, args.hostname)
    crypto.save_cert_key(server_cert, server_key, str(output_dir / "server.pem"), str(output_dir / "server.key"), password)
    print(f"    Server cert: {output_dir / 'server.pem'}")
    print(f"    Server key:  {output_dir / 'server.key'}")

    # Calculate and save fingerprint
    fingerprint = crypto.calculate_fingerprint(server_cert)
    (output_dir / "server_fingerprint.txt").write_text(fingerprint)
    print(f"    Server fingerprint: {fingerprint}")

    # Generate agent certs
    print(f"[+] Generating {args.agents} agent certificates...")
    for i in range(1, args.agents + 1):
        agent_key, agent_cert = crypto.generate_client_cert(ca_key, ca_cert, i)
        crypto.save_cert_key(agent_cert, agent_key,
                              str(agents_dir / f"agent-{i}.pem"),
                              str(agents_dir / f"agent-{i}.key"),
                              password)

    print(f"    Agent certs in: {agents_dir}")

    # Generate master HMAC key
    import secrets
    master_key = secrets.token_bytes(32)
    (output_dir / "master.key").write_bytes(master_key)
    print(f"    Master HMAC key: {output_dir / 'master.key'}")

    # Validate everything we just generated
    print("\n[+] Validating generated PKI...")
    ok, warnings = verify_pki(str(output_dir), hostname=args.hostname)
    if warnings:
        for w in warnings:
            print(f"  {'✗' if 'FALTA' in w or 'MISMATCH' in w or 'EXPIRAD' in w or 'Assinatura' in w else '⚠'} {w}")
    if ok:
        print("\n[+] PKI validation PASSED")
    else:
        print("\n[!] PKI validation FAILED")
        return 1

    print("\n[+] PKI setup complete!")
    print("Next steps:")
    print("1. Update config.yaml with server_cert_fingerprint")
    print("2. Distribute agent certs from certs/agents/ to agents")
    print("3. Start C2 server: python3 cli.py server")
    return 0


if __name__ == "__main__":
    sys.exit(main())
