#!/usr/bin/env python3
"""
C2 Framework - Validação Completa Pós-Instalação
Roda: python3 validate.py
Verifica: servidores, certificados, dashboard, auditoria, stagers, agentes.
"""
import sys
import subprocess
import json
import time
import urllib.request
import socket
from pathlib import Path

PROJECT_DIR = Path(__file__).parent
CONFIG_FILE = PROJECT_DIR / "config.yaml"

def load_config():
    import yaml
    with open(CONFIG_FILE) as f:
        return yaml.safe_load(f)

def check_tcp(host, port, timeout=3):
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.close()
        return True, ""
    except Exception as e:
        return False, str(e)

def check_http(url, timeout=5, expect_status=200):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "C2-Validate"})
        resp = urllib.request.urlopen(req, timeout=timeout)
        return resp.status == expect_status, f"HTTP {resp.status}"
    except Exception as e:
        return False, str(e)

def check_stager(host, port, platform):
    """Testa stager universal via token one-time (simulado)."""
    # Em produção, você usaria token real. Aqui testa se endpoint responde.
    url = f"http://{host}:{port}/{platform}"
    ok, msg = check_http(url, timeout=5)
    if ok:
        # Verifica se resposta parece stager (contém bash/ps1)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "C2-Validate"})
            content = urllib.request.urlopen(req, timeout=5).read().decode(errors="ignore")
            if platform == "linux" and ("bash" in content or "INSTALL_DIR" in content):
                return True, "stager bash OK"
            if platform == "windows" and ("PowerShell" in content or "iex" in content or "C2AgentConsumer" in content):
                return True, "stager ps1 OK"
        except Exception:
            pass
    return ok, msg

def main():
    cfg = load_config()
    host = "127.0.0.1"  # localhost checks
    c2_port = cfg["server"]["c2_port"]
    http_port = cfg["server"]["http_port"]
    dash_port = 8080  # fixo no dashboard

    print(f"{'='*60}")
    print(f" C2 VALIDAÇÃO - {host}:{c2_port}/{http_port}/{dash_port}")
    print(f"{'='*60}\n")

    results = []

    # 1. C2 Server (TCP mTLS)
    ok, msg = check_tcp(host, c2_port)
    results.append(("C2 Server (TCP 4444)", ok, msg))

    # 2. Payload Server (HTTP)
    ok, msg = check_http(f"http://{host}:{http_port}/health")
    results.append(("Payload Server /health", ok, msg))

    # 3. Stagers
    ok, msg = check_stager(host, http_port, "linux")
    results.append(("Stager Linux (/linux)", ok, msg))
    ok, msg = check_stager(host, http_port, "win")
    results.append(("Stager Windows (/win)", ok, msg))

    # 4. Dashboard
    ok, msg = check_http(f"http://{host}:{dash_port}/login")
    results.append(("Dashboard /login", ok, msg))
    ok, msg = check_http(f"http://{host}:{dash_port}/api/agents", expect_status=401)
    results.append(("Dashboard /api/agents (auth required)", ok, msg))

    # 5. Certificados
    certs = [
        ("CA", "certs/ca.pem"),
        ("Server", "certs/server.pem"),
        ("Server Key", "certs/server.key"),
        ("Agent-1", "certs/agents/agent-1.pem"),
        ("Agent-2", "certs/agents/agent-2.pem"),
    ]
    for name, path in certs:
        p = PROJECT_DIR / path
        ok = p.exists() and p.stat().st_size > 0
        results.append((f"Cert {name} ({path})", ok, "OK" if ok else "MISSING"))

    # 6. Fingerprint
    fp_file = PROJECT_DIR / "certs/server_fingerprint.txt"
    ok = fp_file.exists() and len(fp_file.read_text().strip()) == 64
    results.append(("Server Fingerprint SHA256", ok, fp_file.read_text().strip()[:16] + "..." if ok else "MISSING"))

    # 7. Binários compilados
    bins = [
        ("Linux Agent", "dist/linux/c2-agent-linux-*"),
        ("Windows Agent", "dist/windows/c2-agent-windows.exe"),
    ]
    for name, pattern in bins:
        matches = list(PROJECT_DIR.glob(pattern))
        ok = len(matches) > 0 and matches[0].stat().st_size > 1000000  # > 1MB
        size = f"{matches[0].stat().st_size/1024/1024:.1f}MB" if ok else "N/A"
        results.append((f"Binary {name}", ok, size))

    # 8. Auditoria
    audit_log = PROJECT_DIR / "logs/audit.jsonl"
    if audit_log.exists():
        # Verifica chain
        result = subprocess.run([
            sys.executable, "cli_audit.py", "verify", "--log", str(audit_log)
        ], capture_output=True, text=True, cwd=PROJECT_DIR)
        ok = result.returncode == 0
        results.append(("Audit Log Chain", ok, "Valid" if ok else result.stdout.strip()))
    else:
        results.append(("Audit Log Chain", False, "NOT FOUND"))

    # 9. Systemd services (se existirem)
    for svc in ["c2-server", "c2-payload", "c2-dashboard"]:
        result = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True)
        ok = result.returncode == 0 and result.stdout.strip() == "active"
        results.append((f"Systemd {svc}", ok, result.stdout.strip()))

    # ── Output ──
    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)

    for name, ok, msg in results:
        status = "✓ PASS" if ok else "✗ FAIL"
        print(f"  [{status}] {name}: {msg}")

    print(f"\n{'='*60}")
    print(f" RESULTADO: {passed}/{total} OK")
    print(f"{'='*60}")

    if passed == total:
        print("\n✅ TUDO VALIDADO - Servidor pronto para operação")
        return 0
    else:
        print(f"\n❌ {total - passed} FALHAS - Revise acima")
        return 1

if __name__ == "__main__":
    sys.exit(main())