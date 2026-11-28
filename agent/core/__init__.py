"""
C2 Agent Core Package
Unified agent core with transport, crypto, beacon, fronting.
"""
from .transport import Transport, TLSTransport, WebSocketTransport, HTTPTransport
from .crypto import AgentCrypto, ECDHKeyExchange, KeyRotation
from .beacon import BeaconManager, JitterStrategy, FallbackEndpoints
from .fronting import DomainFronting, CloudflareFronting, CloudFrontFronting

__all__ = [
    "Transport", "TLSTransport", "WebSocketTransport", "HTTPTransport",
    "AgentCrypto", "ECDHKeyExchange", "KeyRotation",
    "BeaconManager", "JitterStrategy", "FallbackEndpoints",
    "DomainFronting", "CloudflareFronting", "CloudFrontFronting",
]
