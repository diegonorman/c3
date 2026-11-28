"""Agent modules with a shared async ``run(params)`` contract."""

# Re-export key utilities for module authors
from ._shared import (
    run_cmd, run_shell, ps_script, ps_escape,
    params, as_bool, as_int,
    under_lab_root, safe_path,
    ok, fail, truncate,
    LAB_ROOT, DEFAULT_SUBPROCESS_TIMEOUT,
    LONG_SUBPROCESS_TIMEOUT, SENSITIVE_SUBPROCESS_TIMEOUT,
)
from .exfil_engine import ExfilEngine, ExfilChannel, ChannelFactory, StreamCrypto, ExfilCheckpoint
from .lateral_engine import (
    LateralPlanner, CredentialStore, Credential, Target, TargetScanner,
    MovementTechniques, MovementResult
)
from .persist_engine import (
    PersistenceManager, PersistenceManifest, ManifestSigner,
    PersistenceEntry, PersistenceVectors, ContainerDetector
)
from .inject_engine import (
    InjectorManager, InjectionResult, LinuxInjector, WindowsInjector
)
from .pivot_engine import (
    PivotManager, PivotSession, SOCKS5Protocol
)
from .creddump_engine import (
    CredentialManager, CredentialStore, Credential, ExtractionResult,
    DPAPIHelper, BrowserExtractor, SSHExtractor, WiFiExtractor, LSASS_Extractor
)
from .marketplace_engine import (
    ModuleMarketplace, ModuleCatalog, ModuleManifest,
    ModuleSigner, ProtocolV3, AutoRollback
)

__all__ = [
    # _shared
    "run_cmd", "run_shell", "ps_script", "ps_escape",
    "params", "as_bool", "as_int",
    "under_lab_root", "safe_path",
    "ok", "fail", "truncate",
    "LAB_ROOT", "DEFAULT_SUBPROCESS_TIMEOUT",
    "LONG_SUBPROCESS_TIMEOUT", "SENSITIVE_SUBPROCESS_TIMEOUT",
    # exfil_engine
    "ExfilEngine", "ExfilChannel", "ChannelFactory", "StreamCrypto", "ExfilCheckpoint",
    # lateral_engine
    "LateralPlanner", "CredentialStore", "Credential", "Target", "TargetScanner",
    "MovementTechniques", "MovementResult",
    # persist_engine
    "PersistenceManager", "PersistenceManifest", "ManifestSigner",
    "PersistenceEntry", "PersistenceVectors", "ContainerDetector",
    # inject_engine
    "InjectorManager", "InjectionResult", "LinuxInjector", "WindowsInjector",
    # pivot_engine
    "PivotManager", "PivotSession", "SOCKS5Protocol",
    # creddump_engine
    "CredentialManager", "CredentialStore", "Credential", "ExtractionResult",
    "DPAPIHelper", "BrowserExtractor", "SSHExtractor", "WiFiExtractor", "LSASS_Extractor",
    # marketplace_engine
    "ModuleMarketplace", "ModuleCatalog", "ModuleManifest",
    "ModuleSigner", "ProtocolV3", "AutoRollback",
]