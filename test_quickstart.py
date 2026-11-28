#!/usr/bin/env python3
"""
C2 Framework - Quickstart test script
Tests the full quickstart flow
"""
import os
import sys
import subprocess
import time
import requests
from pathlib import Path

PROJECT_DIR = Path(__file__).parent
QUICKSTART_C2_PORT = 14444
QUICKSTART_HTTP_PORT = 18000


def run_cmd(cmd, cwd=None, check=True):
    """Run command and return result."""
    print(f"$ {cmd}")
    result = subprocess.run(cmd, shell=True, cwd=cwd or PROJECT_DIR, capture_output=True, text=True)
    if result.stdout:
        print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    if check and result.returncode != 0:
        raise RuntimeError(f"Command failed: {cmd}")
    return result


def test_quickstart():
    """Test quickstart command."""
    print("=" * 60)
    print("TEST: quickstart")
    print("=" * 60)

    # Use unique ports to avoid conflicts with Docker containers
    c2_port = 14444
    http_port = 18000

    # Clean previous runs
    run_cmd("rm -rf certs payloads logs sessions .quickstart_pids", check=False)

    # Run quickstart
    result = run_cmd(
        f"python3 cli.py quickstart --host 127.0.0.1 --c2-port {QUICKSTART_C2_PORT} --http-port {QUICKSTART_HTTP_PORT} --platforms linux --profile default",
        check=False
    )

    if result.returncode != 0:
        print("❌ quickstart failed")
        return False

    # Check outputs
    checks = [
        ("certs/ca.pem", "CA certificate"),
        ("certs/server.pem", "Server certificate"),
        ("certs/server_fingerprint.txt", "Server fingerprint"),
        ("certs/agents/agent-1.pem", "Agent 1 cert"),
        ("certs/agents/agent-1.key", "Agent 1 key"),
        ("config.yaml", "Config file"),
        ("dist/linux_stager.sh", "Linux stager"),
        ("logs/c2_async_server.log", "C2 async server log"),
        ("logs/payload_server.log", "Payload server log"),
        (".quickstart_pids", "PID file"),
    ]

    all_ok = True
    for path, desc in checks:
        full = PROJECT_DIR / path
        if full.exists():
            print(f"✅ {desc}: {path}")
        else:
            print(f"❌ {desc}: {path} (MISSING)")
            all_ok = False

    # Check config.yaml has fingerprint
    config = (PROJECT_DIR / "config.yaml").read_text()
    if "server_cert_fingerprint:" in config and len(config.split("server_cert_fingerprint:")[1].split()[0]) == 64:
        print("✅ Config has valid fingerprint")
    else:
        print("❌ Config missing fingerprint")
        all_ok = False

    # Store ports for other tests
    test_quickstart.c2_port = c2_port
    test_quickstart.http_port = http_port
    return all_ok


def test_servers_running():
    """Test that servers are running."""
    print("\n" + "=" * 60)
    print("TEST: servers running")
    print("=" * 60)

    # Use the same ports from quickstart test
    c2_port = getattr(test_quickstart, "c2_port", QUICKSTART_C2_PORT)
    http_port = getattr(test_quickstart, "http_port", QUICKSTART_HTTP_PORT)

    time.sleep(25)  # Wait for servers to start (payload server needs more time)

    # Test C2 server (TCP) - just check port is open
    import socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2)
    result = sock.connect_ex(('127.0.0.1', c2_port))
    sock.close()
    if result == 0:
        print(f"✅ C2 server port {c2_port} open")
    else:
        print(f"❌ C2 server port {c2_port} not open")
        return False

    # Test payload server (HTTP) - use universal stager endpoint as health check
    # (legacy mode doesn't have /health endpoint)
    # Use unique tokens for each request due to one-time token mechanism
    import uuid
    token1 = uuid.uuid4().hex[:16]
    try:
        resp = requests.get(f"http://127.0.0.1:{http_port}/claude?t={token1}", timeout=5)
        if resp.status_code == 200 and ("C2 Universal" in resp.text or "bash" in resp.text or "INSTALL_DIR" in resp.text or len(resp.text) > 100):
            print("✅ Payload server responding on 8000")
        else:
            print(f"❌ Payload server returned {resp.status_code}")
            print(f"   Response preview: {resp.text[:200]}")
            return False
    except Exception as e:
        print(f"❌ Payload server not responding: {e}")
        return False

    # Test universal stager endpoint with another unique token
    token2 = uuid.uuid4().hex[:16]
    try:
        resp = requests.get(f"http://127.0.0.1:{http_port}/claude?t={token2}", timeout=5)
        if resp.status_code == 200 and ("C2 Universal" in resp.text or "bash" in resp.text or "INSTALL_DIR" in resp.text or len(resp.text) > 100):
            print("✅ Universal stager endpoint working")
        else:
            print(f"❌ Universal stager failed: {resp.status_code}")
            print(f"   Response preview: {resp.text[:200]}")
            return False
    except Exception as e:
        print(f"❌ Universal stager error: {e}")
        return False

    # Test file-based stager endpoint (legacy)
    try:
        resp = requests.get(f"http://127.0.0.1:{http_port}/linux", timeout=5)
        if resp.status_code == 200:
            print("✅ File-based stager endpoint working")
        elif resp.status_code == 404:
            print("⚠️  File-based stager not found (expected if no pre-generated stager)")
        else:
            print(f"❌ File-based stager returned {resp.status_code}")
            return False
    except Exception as e:
        print(f"❌ File-based stager error: {e}")
        return False

    return True


def test_dashboard():
    """Test dashboard endpoints."""
    print("\n" + "=" * 60)
    print("TEST: dashboard")
    print("=" * 60)

    dash_port = 18080

    # Start dashboard in background with --no-auth flag
    dash_proc = subprocess.Popen(
        [sys.executable, "web_dashboard.py", "--no-auth", "--port", str(dash_port)],
        cwd=PROJECT_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    time.sleep(5)  # Wait for dashboard to fully start

    # Verify process is alive
    if dash_proc.poll() is not None:
        stdout, stderr = dash_proc.communicate()
        print(f"❌ Dashboard process died: {stdout.decode()[:200]} {stderr.decode()[:200]}")
        return False

    try:
        # With --no-auth, no login required - test endpoints directly
        # Test agents API (should work without auth in no-auth mode)
        resp = requests.get(f"http://127.0.0.1:{dash_port}/api/agents", timeout=5)
        if resp.status_code == 200:
            print("✅ /api/agents works (no-auth mode)")
        else:
            print(f"❌ /api/agents failed: {resp.status_code}")
            print(f"   Response: {resp.text[:200]}")
            return False

        # Test partials
        resp = requests.get(f"http://127.0.0.1:{dash_port}/partials/agents", timeout=5)
        if resp.status_code == 200:
            print("✅ /partials/agents works (no-auth mode)")
        else:
            print(f"❌ /partials/agents failed: {resp.status_code}")
            print(f"   Response: {resp.text[:200]}")
            return False

        return True
    finally:
        dash_proc.terminate()
        try:
            dash_proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            dash_proc.kill()


def cleanup():
    """Clean up test artifacts."""
    run_cmd("rm -rf certs payloads logs sessions .quickstart_pids", check=False)
    # Kill any remaining processes
    run_cmd("pkill -f 'c2_async_server' 2>/dev/null; pkill -f 'secure_payload_server' 2>/dev/null; pkill -f 'web_dashboard' 2>/dev/null", check=False)

    # Wait a bit for processes to die
    time.sleep(1)


def main():
    print("C2 Framework - Quickstart Integration Test")
    print("=" * 60)

    try:
        # Test quickstart
        if not test_quickstart():
            print("\n❌ QUICKSTART TEST FAILED")
            return 1

        # Test servers
        if not test_servers_running():
            print("\n❌ SERVERS TEST FAILED")
            return 1

        # Test dashboard
        if not test_dashboard():
            print("\n❌ DASHBOARD TEST FAILED")
            return 1

        print("\n" + "=" * 60)
        print("✅ ALL TESTS PASSED")
        print("=" * 60)
        return 0

    except Exception as e:
        print(f"\n❌ TEST ERROR: {e}")
        import traceback
        traceback.print_exc()
        return 1
    finally:
        cleanup()


if __name__ == "__main__":
    sys.exit(main())
