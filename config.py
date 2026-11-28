import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, field


@dataclass
class TLSSettings:
    enabled: bool = True
    cert_file: str = "certs/server.pem"
    key_file: str = "certs/server.key"
    ca_file: str = "certs/ca.pem"
    verify_client: bool = True
    server_cert_fingerprint: str = ""


@dataclass
class SecuritySettings:
    hmac_enabled: bool = True
    hmac_algorithm: str = "sha256"
    agent_timeout: int = 300
    max_agents: int = 100
    rate_limit_per_agent: int = 10


@dataclass
class PersistenceSettings:
    linux: dict = field(default_factory=lambda: {
        "method": "systemd_user",
        "paths": [
            os.path.expanduser("~/.config/systemd/user/"),
            os.path.expanduser("~/.bashrc"),
            os.path.expanduser("~/.profile")
        ]
    })
    windows: dict = field(default_factory=lambda: {
        "method": "wmi_event",
        "paths": [
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "WMI:__FilterToConsumerBinding"
        ]
    })

    @property
    def linux_paths(self) -> list:
        """Backward-compatible access to expanded Linux persistence paths."""
        return list(self.linux.get("paths", []))

    @property
    def windows_paths(self) -> list:
        """Backward-compatible access to Windows persistence paths."""
        return list(self.windows.get("paths", []))


@dataclass
class StagerSettings:
    linux: dict = field(default_factory=lambda: {
        "agent_path": "/tmp/.c2_agent",
        "obfuscate": True,
        "anti_debug": True,
        "anti_vm": True
    })
    windows: dict = field(default_factory=lambda: {
        "agent_path": "$env:TEMP\\c2_agent",
        "obfuscate": True,
        "amsi_bypass": True,
        "etw_bypass": True
    })
    universal_endpoint: str = "/claude"
    stager_url: str = ""
    c2_host: str = ""
    c2_port: int = 4444


@dataclass
class LoggingSettings:
    level: str = "INFO"
    format: str = "json"
    file: str = "logs/c2_{date}.jsonl"
    console: bool = True
    rotation: str = "daily"
    retention_days: int = 30


@dataclass
class ModuleSettings:
    auto_load: bool = True
    paths: list = field(default_factory=lambda: ["modules/linux", "modules/windows"])
    catalog: dict = field(default_factory=lambda: {
        "url": "",
        "public_key_b64": "",
        "auth_token": "",
        "cache_dir": str(Path.home() / ".c2" / "modules"),
    })


@dataclass
class ServerSettings:
    host: str = "0.0.0.0"
    c2_port: int = 4444
    http_port: int = 8000
    buffer_size: int = 8192


@dataclass
class Config:
    server: ServerSettings = field(default_factory=ServerSettings)
    tls: TLSSettings = field(default_factory=TLSSettings)
    security: SecuritySettings = field(default_factory=SecuritySettings)
    persistence: PersistenceSettings = field(default_factory=PersistenceSettings)
    stager: StagerSettings = field(default_factory=StagerSettings)
    logging: LoggingSettings = field(default_factory=LoggingSettings)
    modules: ModuleSettings = field(default_factory=ModuleSettings)

    @classmethod
    def load(cls, path: str = "config.yaml") -> "Config":
        config_file = Path(path)
        if not config_file.exists():
            return cls()

        with open(config_file, 'r') as f:
            data = yaml.safe_load(f)

        modules_data = dict(data.get('modules', {}))
        catalog_data = dict(modules_data.get('catalog', {}))
        catalog_data['auth_token'] = os.environ.get(
            'MODULE_CATALOG_AUTH_TOKEN', catalog_data.get('auth_token', '')
        )
        modules_data['catalog'] = catalog_data

        return cls(
            server=ServerSettings(**data.get('server', {})),
            tls=TLSSettings(**data.get('tls', {})),
            security=SecuritySettings(**data.get('security', {})),
            persistence=PersistenceSettings(**data.get('persistence', {})),
            stager=StagerSettings(**data.get('stager', {})),
            logging=LoggingSettings(**data.get('logging', {})),
            modules=ModuleSettings(**modules_data),
        )

    def save(self, path: str = "config.yaml"):
        data = {
            'server': self.server.__dict__,
            'tls': self.tls.__dict__,
            'security': self.security.__dict__,
            'persistence': self.persistence.__dict__,
            'stager': self.stager.__dict__,
            'logging': self.logging.__dict__,
            'modules': self.modules.__dict__,
        }
        with open(path, 'w') as f:
            yaml.dump(data, f, default_flow_style=False)


CONFIG = Config.load()
