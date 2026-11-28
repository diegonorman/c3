#!/usr/bin/env python3
"""
C2 Framework - C2 Server configuration parser with validation
"""
import yaml
import os
import ipaddress
from pathlib import Path
from typing import Dict, Any


def load_config(path: str = "config.yaml") -> Dict[str, Any]:
    """Load and validate C2 server configuration."""
    config_file = Path(path)
    if not config_file.exists():
        raise FileNotFoundError(f"Configuration file not found: {path}")

    with open(config_file, 'r') as f:
        data = yaml.safe_load(f)

    # Validate sections
    required_sections = ['server', 'tls', 'security', 'persistence', 'stager', 'logging', 'modules']
    for section in required_sections:
        if section not in data:
            raise ValueError(f"Missing required config section: {section}")

    # Validate server
    server = data['server']
    if not isinstance(server.get('c2_port'), int) or not (1 <= server['c2_port'] <= 65535):
        raise ValueError(f"Invalid c2_port: {server.get('c2_port')}")
    if not isinstance(server.get('http_port'), int) or not (1 <= server['http_port'] <= 65535):
        raise ValueError(f"Invalid http_port: {server.get('http_port')}")

    # Validate TLS
    tls = data['tls']
    if tls.get('verify_client', False) and not tls.get('ca_file'):
        raise ValueError("CA file required when verify_client is true")
    if tls.get('server_cert_fingerprint'):
        fp = tls['server_cert_fingerprint']
        if len(fp) != 64:
            raise ValueError(f"Invalid server_cert_fingerprint length: {len(fp)} (expected 64 hex chars)")
        try:
            int(fp, 16)
        except ValueError:
            raise ValueError("server_cert_fingerprint must be hex-encoded SHA256")

    # Validate security
    security = data['security']
    if security.get('hmac_algorithm') not in ['sha256', 'sha384', 'sha512']:
        raise ValueError(f"Invalid HMAC algorithm: {security.get('hmac_algorithm')}")
    if not isinstance(security.get('rate_limit_per_agent'), int) or security['rate_limit_per_agent'] < 1:
        raise ValueError("rate_limit_per_agent must be positive integer")

    # Validate persistence paths (expand tilde)
    import os
    persist = data.get('persistence', {})
    linux_paths = persist.get('linux', {}).get('paths', [])
    expanded_paths = []
    for p in linux_paths:
        expanded = os.path.expanduser(p)
        if expanded != p:
            print(f"[WARNING] Expanded tilde in persistence path: {p} -> {expanded}")
        expanded_paths.append(expanded)
    persist['linux']['paths'] = expanded_paths

    # Validate stager
    stager = data.get('stager', {})
    # Check for placeholder IPs
    for plat in ['linux', 'windows']:
        plat_cfg = stager.get(plat, {})
        agent_path = plat_cfg.get('agent_path', '')
        if 'SEU_IP' in agent_path or 'SEU_HOST' in agent_path:
            print(f"[WARNING] Stager {plat} agent_path contains placeholder IP: {agent_path}")

    return data


def validate_stager(stager_config: Dict[str, Any], platform: str) -> bool:
    """Validate stager configuration for a specific platform."""
    plat_cfg = stager_config.get(platform, {})
    if not plat_cfg:
        print(f"[WARNING] No stager config for {platform}")
        return False

    agent_path = plat_cfg.get('agent_path', '')
    if not agent_path:
        print(f"[ERROR] No agent_path for {platform}")
        return False

    # Check for random placeholder
    if '{random}' not in agent_path and 'random' not in agent_path.lower():
        print(f"[WARNING] Stager path doesn't include random element: {agent_path}")

    return True


if __name__ == "__main__":
    import sys

    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"
    try:
        config = load_config(config_path)
        print(f"Configuration loaded successfully from {config_path}")
        print(f"Server: {config['server']['host']}:{config['server']['c2_port']}")
        print(f"TLS: enabled={config['tls']['enabled']}, verify_client={config['tls']['verify_client']}")
        print(f"HMAC: {config['security']['hmac_algorithm']}, rate_limit={config['security']['rate_limit_per_agent']}")
        print(f"Modules: auto_load={config['modules']['auto_load']}")

        # Validate stagers
        for plat in ['linux', 'windows']:
            validate_stager(config.get('stager', {}), plat)

    except Exception as e:
        print(f"Configuration error: {e}")
        sys.exit(1)