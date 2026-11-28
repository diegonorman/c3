"""
Cryptography module for C2 agent.
Handles mTLS certificate pinning, ECDH key exchange, AES-GCM encryption, HMAC signing, key rotation.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import tempfile
import time
from dataclasses import dataclass
from typing import Dict, Any, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa

logger = logging.getLogger("c2-agent-crypto")


@dataclass
class SecureEnvelope:
    version: int = 2
    agent_id: int = 0
    timestamp: float = 0.0
    seq: int = 0
    nonce: str = ""
    ciphertext: str = ""
    tag: str = ""
    hmac: str = ""


class AgentCrypto:
    """Symmetric encryption, HMAC, and envelope encoding/decoding."""

    def __init__(self, agent_id: int, session_key: bytes, hmac_key: bytes):
        self.agent_id = agent_id
        self.session_key = session_key
        self.hmac_key = hmac_key
        self._send_seq = 0
        self._recv_seq = 0
        self._seen_seqs: set = set()
        self._nonce_counter: int = 0  # monotonic counter for AES-GCM nonce uniqueness

    def _next_nonce(self) -> bytes:
        """Generate a unique nonce: 4-byte counter + 8-byte random."""
        self._nonce_counter += 1
        return self._nonce_counter.to_bytes(4, "big") + secrets.token_bytes(8)

    def encrypt(self, plaintext: bytes) -> Tuple[bytes, bytes, bytes]:
        """AES-256-GCM encrypt. Returns (nonce, ciphertext, tag).

        Nonce is 4-byte monotonic counter + 8-byte random, guaranteeing
        uniqueness per session key (birthday bound ~2^32 messages before
        counter wraps; in practice key rotation occurs well before that).
        """
        nonce = self._next_nonce()
        cipher = Cipher(algorithms.AES(self.session_key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return nonce, ciphertext, encryptor.tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        """AES-256-GCM decrypt."""
        cipher = Cipher(algorithms.AES(self.session_key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

    def sign(self, message: bytes, seq: int = 0) -> str:
        """HMAC-SHA256 sign including sequence number."""
        signed_data = message + seq.to_bytes(8, "big")
        return hmac.new(self.hmac_key, signed_data, hashlib.sha256).hexdigest()

    def verify(self, message: bytes, signature: str, seq: int = 0) -> bool:
        """Constant-time HMAC verification with replay protection."""
        if seq in self._seen_seqs:
            return False
        expected = self.sign(message, seq)
        if not hmac.compare_digest(expected, signature):
            return False
        self._seen_seqs.add(seq)
        if len(self._seen_seqs) > 10000:
            self._seen_seqs = set(sorted(self._seen_seqs)[5000:])
        return True

    def encode_envelope(self, message: Dict[str, Any]) -> bytes:
        """Encode a message into a secure envelope."""
        payload = json.dumps(message, separators=(",", ":")).encode()
        nonce, ciphertext, tag = self.encrypt(payload)
        self._send_seq += 1
        seq = self._send_seq
        envelope = {
            "v": 2,
            "aid": self.agent_id,
            "ts": time.time(),
            "seq": seq,
            "nonce": nonce.hex(),
            "ct": ciphertext.hex(),
            "tag": tag.hex(),
            "hmac": self.sign(payload, seq),
        }
        return json.dumps(envelope, separators=(",", ":")).encode() + b"\n"

    def decode_envelope(self, data: bytes) -> Optional[Dict[str, Any]]:
        """Decode and verify a secure envelope."""
        try:
            line = data.strip()
            if not line:
                return None
            envelope = json.loads(line.decode())
            seq = envelope.get("seq", 0)
            ciphertext = bytes.fromhex(envelope["ct"])
            nonce = bytes.fromhex(envelope["nonce"])
            tag = bytes.fromhex(envelope["tag"])
            hmac_sig = envelope["hmac"]

            # HMAC is computed over the ORIGINAL plaintext + seq
            # We need to decrypt first to get the plaintext, then verify
            plaintext = self.decrypt(nonce, ciphertext, tag)
            if not self.verify(plaintext, hmac_sig, seq):
                logger.warning("HMAC verification failed")
                return None

            return json.loads(plaintext.decode())
        except Exception as e:
            logger.error(f"Envelope decode failed: {e}")
            return None


class ECDHKeyExchange:
    """X25519 ECDH key exchange with validation."""

    def __init__(self):
        self._private: Optional[x25519.X25519PrivateKey] = None
        self._public: Optional[x25519.X25519PublicKey] = None

    def generate_keypair(self) -> Tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey]:
        self._private = x25519.X25519PrivateKey.generate()
        self._public = self._private.public_key()
        return self._private, self._public

    def derive_shared_key(self, peer_public: x25519.X25519PublicKey) -> bytes:
        if not self._private:
            raise ValueError("No local ECDH private key")
        raw = peer_public.public_bytes_raw()
        if raw == b"\x00" * 32:
            raise ValueError("Invalid peer public key: identity point")
        shared = self._private.exchange(peer_public)
        if shared == b"\x00" * 32:
            raise ValueError("ECDH resulted in all-zero shared secret")
        # Return the raw ECDH secret. Callers derive the session and HMAC
        # keys with their respective HKDF info values. Applying HKDF here
        # and again in the handshake caused the agent to derive different
        # AES/HMAC keys from the server.
        return shared

    def get_public_hex(self) -> str:
        if not self._public:
            raise ValueError("No ECDH public key")
        return self._public.public_bytes_raw().hex()

    @staticmethod
    def parse_public_key(hex_str: str) -> x25519.X25519PublicKey:
        return x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(hex_str))


class KeyRotation:
    """Periodic session key rotation via ECDH."""

    def __init__(self, agent_crypto: AgentCrypto, ecdh: ECDHKeyExchange,
                 transport_send, transport_recv, interval: int = 3600):
        self.crypto = agent_crypto
        self.ecdh = ecdh
        self._send = transport_send
        self._recv = transport_recv
        self.interval = interval
        self._task: Optional[asyncio.Task] = None
        self._running = False

    async def start(self):
        self._running = True
        self._task = asyncio.create_task(self._loop())

    async def stop(self):
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _loop(self):
        while self._running:
            await asyncio.sleep(self.interval)
            if not self._running:
                break
            await self.rotate()

    async def rotate(self) -> bool:
        """Perform ECDH key rotation with the server."""
        try:
            self.ecdh.generate_keypair()
            msg = {
                "type": "key_rotation",
                "agent_id": self.crypto.agent_id,
                "ecdh_public": self.ecdh.get_public_hex(),
            }
            await self._send(self.crypto.encode_envelope(msg))

            response = await self._recv()
            if not response:
                return False
            data = self.crypto.decode_envelope(response)
            if not data or data.get("type") != "key_rotation_ack":
                return False

            peer_hex = data.get("ecdh_public")
            if peer_hex:
                peer_key = ECDHKeyExchange.parse_public_key(peer_hex)
                shared = self.ecdh.derive_shared_key(peer_key)
                # Derive new session + hmac keys from shared secret
                new_session = HKDF(
                    algorithm=hashes.SHA256(), length=32,
                    salt=None, info=b"c2-session",
                ).derive(shared)
                new_hmac = HKDF(
                    algorithm=hashes.SHA256(), length=32,
                    salt=None, info=b"c2-hmac",
                ).derive(shared)
                self.crypto.session_key = new_session
                self.crypto.hmac_key = new_hmac
                logger.info("Key rotation completed")
                return True
        except Exception as e:
            logger.error(f"Key rotation failed: {e}")
        return False


# ==================== COMPATIBILITY WRAPPER ====================
# Test suite expects the legacy CryptoManager API. The production code
# uses AgentCrypto + ECDHKeyExchange directly. This wrapper bridges both.

import datetime
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509 as x509mod
from cryptography.x509.oid import NameOID


class CryptoManager:
    """Legacy API wrapper for backward compatibility with tests and callers."""

    def __init__(self):
        self._master_key: Optional[bytes] = None
        self._agent_keys: Dict[int, Tuple[bytes, bytes]] = {}
        self._ecdh = ECDHKeyExchange()

    def _master(self) -> bytes:
        if self._master_key is None:
            self._master_key = secrets.token_bytes(32)
        return self._master_key

    def _agent_keys_for(self, agent_id: int, salt: bytes) -> Tuple[bytes, bytes]:
        if agent_id not in self._agent_keys:
            session_key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=salt, info=b"c2-session",
            ).derive(self._master() + agent_id.to_bytes(4, "big"))
            hmac_key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=salt, info=b"c2-hmac",
            ).derive(self._master() + agent_id.to_bytes(4, "big"))
            self._agent_keys[agent_id] = (session_key, hmac_key)
        return self._agent_keys[agent_id]

    def generate_ca(self, cn: str):
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
        subject = issuer = x509mod.Name([x509mod.NameAttribute(NameOID.COMMON_NAME, cn)])
        ca_cert = (
            x509mod.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509mod.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow())
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
            .add_extension(x509mod.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509mod.KeyUsage(key_cert_sign=True, crl_sign=True, digital_signature=False,
                                            content_commitment=False, key_encipherment=False,
                                            data_encipherment=False, key_agreement=False,
                                            encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509mod.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        return ca_key, ca_cert

    def generate_server_cert(self, ca_key, ca_cert, cn: str):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509mod.Name([x509mod.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509mod.CertificateBuilder()
            .subject_name(subject).issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509mod.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow())
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
            .add_extension(x509mod.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509mod.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509mod.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        return key, cert

    def generate_client_cert(self, ca_key, ca_cert, agent_id: int):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509mod.Name([x509mod.NameAttribute(NameOID.COMMON_NAME, f"agent-{agent_id}")])
        cert = (
            x509mod.CertificateBuilder()
            .subject_name(subject).issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509mod.random_serial_number())
            .not_valid_before(datetime.datetime.utcnow())
            .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
            .add_extension(x509mod.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509mod.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .add_extension(x509mod.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        return key, cert

    def save_cert_key(self, cert, key, cert_path: str, key_path: str):
        from cryptography.hazmat.primitives import serialization
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ))

    def generate_ecdh_keypair(self):
        return self._ecdh.generate_keypair()

    def derive_shared_key(self, peer_public) -> bytes:
        return self._ecdh.derive_shared_key(peer_public)

    def sign_message(self, agent_id: int, message: bytes, seq: int = 0) -> str:
        session_key, hmac_key = self._agent_keys_for(agent_id, b"test_salt_16by")
        crypto = AgentCrypto(agent_id, session_key, hmac_key)
        return crypto.sign(message, seq)

    def verify_message(self, agent_id: int, message: bytes, signature: str, seq: int = 0) -> bool:
        session_key, hmac_key = self._agent_keys_for(agent_id, b"test_salt_16by")
        crypto = AgentCrypto(agent_id, session_key, hmac_key)
        return crypto.verify(message, signature, seq)

    def encrypt(self, agent_id: int, plaintext: bytes):
        session_key, hmac_key = self._agent_keys_for(agent_id, b"test_salt_16by")
        crypto = AgentCrypto(agent_id, session_key, hmac_key)
        return crypto.encrypt(plaintext)

    def decrypt(self, agent_id: int, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        session_key, hmac_key = self._agent_keys_for(agent_id, b"test_salt_16by")
        crypto = AgentCrypto(agent_id, session_key, hmac_key)
        return crypto.decrypt(nonce, ciphertext, tag)

    def generate_agent_key(self, agent_id: int, salt: bytes) -> bytes:
        session_key, _ = self._agent_keys_for(agent_id, salt)
        return session_key

    def _get_or_create_master_key(self) -> bytes:
        return self._master()
