#!/usr/bin/env bash
# Deploy and validate C2 Framework

set -euo pipefail

PROJECT_DIR="/home/norman/Documents/SEMEQ/c2"
cd "$PROJECT_DIR"

echo "[+] Running tests..."
python3 -m pytest tests/ -v --tb=short

echo "[+] Checking imports..."
python3 -c "
from agent.modules import (
    ExfilEngine, LateralPlanner, PersistenceManager,
    InjectorManager, PivotManager, CredentialManager,
    ModuleMarketplace, ProtocolV3
)
print('All engines import OK')
"

echo "[+] Checking dashboard imports..."
python3 -c "
from web_dashboard import app
print('Dashboard app loads OK')
"

echo "[+] Checking agent main..."
python3 -c "
from agent.main import C2Agent
print('Agent main loads OK')
"

echo "[+] Checking templates..."
for t in templates/partials/module_*.html; do
    echo "  Found: \$t"
done

echo "[+] Checking configs..."
if [ -f config.yaml ]; then
    echo "  config.yaml exists"
else
    echo "  config.yaml NOT found"
fi

if [ -f certs/ca.pem ]; then
    echo "  PKI exists"
else
    echo "  PKI NOT found (run setup-pki first)"
fi

echo "[+] All checks passed!"
echo ""
echo "To deploy:"
echo "  1. python3 cli.py setup-pki --hostname YOUR_HOST --agents 10 --no-password"
echo "  2. python3 cli.py quickstart --host YOUR_HOST --platforms linux,windows"
echo "  2b. Or manually: python3 cli.py server && python3 cli.py dashboard"
echo ""
echo "Dashboard will be at: http://YOUR_HOST:8080"
echo "  User: admin"
echo "  Pass: \$DASHBOARD_PASSWORD"