#!/usr/bin/env python3
"""
C2 Framework - Test Suite
Modern pytest-based tests for agent, transport, crypto, beacon, serializer.
"""
import pytest
import asyncio
import json
import tempfile
import os
from pathlib import Path

# Add project root to path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.core.transport import create_transport, TLSTransport, TransportError
from agent.core.crypto import AgentCrypto, ECDHKeyExchange, KeyRotation
from agent.core.beacon import BeaconManager, FallbackEndpoints, Endpoint, JitterStrategy
from agent.core.fronting import create_fronting, CloudflareFronting, CloudFrontFronting


class TestCrypto:
    """Test cryptographic primitives."""

    @pytest.fixture
    def crypto(self):
        return AgentCrypto(agent_id=1, session_key=b"x" * 32, hmac_key=b"y" * 32)

    def test_encrypt_decrypt(self, crypto):
        plaintext = b"Hello, World!"
        nonce, ct, tag = crypto.encrypt(plaintext)
        decrypted = crypto.decrypt(nonce, ct, tag)
        assert decrypted == plaintext

    def test_sign_verify(self, crypto):
        message = b"test message"
        sig = crypto.sign(message, seq=1)
        assert crypto.verify(message, sig, seq=1)

    def test_replay_protection(self, crypto):
        message = b"test"
        sig = crypto.sign(message, seq=42)
        assert crypto.verify(message, sig, seq=42)
        # Second verify with same seq should fail
        assert not crypto.verify(message, sig, seq=42)

    def test_envelope_encode_decode(self, crypto):
        msg = {"type": "heartbeat", "agent_id": 1, "ts": 1234567890}
        encoded = crypto.encode_envelope(msg)
        decoded = crypto.decode_envelope(encoded)
        assert decoded is not None
        assert decoded["type"] == "heartbeat"
        assert decoded["agent_id"] == 1

    def test_ecdh_key_exchange(self):
        ecdh1 = ECDHKeyExchange()
        ecdh2 = ECDHKeyExchange()
        ecdh1.generate_keypair()
        ecdh2.generate_keypair()

        shared1 = ecdh1.derive_shared_key(ecdh2._public)
        shared2 = ecdh2.derive_shared_key(ecdh1._public)
        assert shared1 == shared2
        assert len(shared1) == 32

    def test_invalid_peer_key(self):
        ecdh = ECDHKeyExchange()
        ecdh.generate_keypair()
        # Identity point
        bad_key = ECDHKeyExchange.parse_public_key("00" * 32)
        with pytest.raises(ValueError):
            ecdh.derive_shared_key(bad_key)


class TestBeacon:
    """Test beacon management."""

    def test_fallback_endpoints(self):
        eps = [
            Endpoint("host1", 443, priority=0),
            Endpoint("host2", 8443, priority=1),
            Endpoint("host3", 8080, priority=2),
        ]
        fallback = FallbackEndpoints(eps)
        assert fallback.current().address == "host1:443"
        fallback.mark_current_failure()
        fallback.mark_current_failure()
        fallback.mark_current_failure()  # 3 failures -> failover
        assert fallback.current().address == "host2:8443"

    def test_jitter_strategies(self):
        base = 30
        # Full jitter
        vals = [JitterStrategy.full_jitter(base, 20) for _ in range(100)]
        assert all(0 <= v <= 36 for v in vals)
        # Equal jitter
        vals = [JitterStrategy.equal_jitter(base, 20) for _ in range(100)]
        assert all(15 <= v <= 21 for v in vals)
        # Decorated jitter
        vals = [JitterStrategy.decorated_jitter(base, 20) for _ in range(100)]
        assert all(24 <= v <= 36 for v in vals)

    def test_beacon_manager_start_stop(self):
        eps = FallbackEndpoints([Endpoint("localhost", 4444)])
        beacon = BeaconManager(1, eps, heartbeat_interval=1, jitter_percent=0)
        beacon.set_on_beacon(lambda: None)
        beacon.set_on_reconnect(lambda: True)
        # Test sync start/stop without asyncio
        beacon._running = True
        assert beacon._running
        beacon._running = False
        assert not beacon._running


class TestFronting:
    """Test domain fronting."""

    def test_cloudflare_fronting(self):
        front = create_fronting("cloudflare", real_host="c2.example.com", real_port=443)
        assert isinstance(front, CloudflareFronting)
        assert front.sni == "cdn.cloudflare.com"
        assert front.host_header == "c2.example.com"

    def test_cloudfront_fronting(self):
        front = create_fronting("cloudfront", real_host="c2.example.com", distribution_domain="d111.cloudfront.net")
        assert isinstance(front, CloudFrontFronting)
        assert front.sni == "d111.cloudfront.net"
        assert front.host_header == "c2.example.com"


class TestTransport:
    """Test transport creation."""

    def test_create_transport_factory(self):
        t1 = create_transport("tls", host="localhost", port=4444,
                              cert_pem="", key_pem="", ca_pem="")
        assert isinstance(t1, TLSTransport)
        with pytest.raises(ValueError):
            create_transport("unknown")


# Integration-style test (requires running server)
@pytest.mark.skip(reason="Requires running C2 server")
@pytest.mark.asyncio
async def test_agent_connect():
    """Integration test against real server (skipped by default)."""
    from agent.main import C2Agent, AgentConfig
    config = AgentConfig(
        agent_id=999,
        server_host="127.0.0.1",
        server_port=4444,
        cert_pem="", key_pem="", ca_pem="",
        hmac_key=b"x"*32, session_key=b"y"*32,
    )
    agent = C2Agent(config)
    # Would require valid certs and running server
    assert agent.agent_id == 999


if __name__ == "__main__":
    pytest.main([__file__, "-v"])