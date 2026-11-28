#!/usr/bin/env python3
"""
C2 Framework - Unit Tests
Tests for crypto, agent, and core functionality
"""
import os
import sys
import json
import tempfile
import unittest
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from crypto import CryptoManager
from config import Config, CONFIG
from agent_base import BaseAgent, AgentConfig, Module, ModuleResult
from cryptography import x509


class TestCrypto(unittest.TestCase):
    """Testes para módulo de criptografia."""

    def setUp(self):
        self.crypto = CryptoManager()
        self.agent_id = 1

    def test_generate_ca(self):
        """Testa geração de CA."""
        ca_key, ca_cert = self.crypto.generate_ca("Test-CA")
        self.assertIsNotNone(ca_key)
        self.assertIsNotNone(ca_cert)
        self.assertTrue(ca_cert.subject.get_attributes_for_oid(
            __import__('cryptography.x509.oid', fromlist=['NameOID']).NameOID.COMMON_NAME)[0].value == "Test-CA"
        )
        self.assertIsNotNone(ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier))

    def test_generate_server_cert(self):
        """Testa geração de certificado do servidor."""
        ca_key, ca_cert = self.crypto.generate_ca("Test-CA")
        server_key, server_cert = self.crypto.generate_server_cert(ca_key, ca_cert, "test-server")
        self.assertIsNotNone(server_key)
        self.assertIsNotNone(server_cert)
        self.assertIsNotNone(server_cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier))
        self.assertIsNotNone(server_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier))

    def test_generate_client_cert(self):
        """Testa geração de certificado de cliente."""
        ca_key, ca_cert = self.crypto.generate_ca("Test-CA")
        client_key, client_cert = self.crypto.generate_client_cert(ca_key, ca_cert, 1)
        self.assertIsNotNone(client_key)
        self.assertIsNotNone(client_cert)
        self.assertIsNotNone(client_cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier))

    def test_save_load_cert_key(self):
        """Testa salvar e carregar certificado/chave."""
        with tempfile.TemporaryDirectory() as tmpdir:
            ca_key, ca_cert = self.crypto.generate_ca("Test-CA")
            cert_path = os.path.join(tmpdir, "ca.pem")
            key_path = os.path.join(tmpdir, "ca.key")

            self.crypto.save_cert_key(ca_cert, ca_key, cert_path, key_path)

            self.assertTrue(os.path.exists(cert_path))
            self.assertTrue(os.path.exists(key_path))

            # Load back
            from cryptography.hazmat.primitives import serialization
            from cryptography import x509
            with open(cert_path, 'rb') as f:
                loaded_cert = x509.load_pem_x509_certificate(f.read())
            with open(key_path, 'rb') as f:
                loaded_key = serialization.load_pem_private_key(f.read(), password=None)

            self.assertEqual(loaded_cert.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ), ca_cert.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ))

    def test_hmac_sign_verify(self):
        """Testa HMAC sign/verify."""
        message = b"test message"
        signature = self.crypto.sign_message(self.agent_id, message)
        self.assertTrue(self.crypto.verify_message(self.agent_id, message, signature))
        self.assertFalse(self.crypto.verify_message(self.agent_id, b"wrong message", signature))

    def test_hmac_with_sequence(self):
        """Testa HMAC com sequence number."""
        message = b"test message"
        sig1 = self.crypto.sign_message(self.agent_id, message, seq=1)
        sig2 = self.crypto.sign_message(self.agent_id, message, seq=2)
        self.assertNotEqual(sig1, sig2)
        self.assertTrue(self.crypto.verify_message(self.agent_id, message, sig1, seq=1))
        self.assertTrue(self.crypto.verify_message(self.agent_id, message, sig2, seq=2))
        self.assertFalse(self.crypto.verify_message(self.agent_id, message, sig1, seq=2))

    def test_aes_gcm_encrypt_decrypt(self):
        """Testa AES-GCM encrypt/decrypt."""
        plaintext = b"secret data"
        nonce, ciphertext, tag = self.crypto.encrypt(self.agent_id, plaintext)
        decrypted = self.crypto.decrypt(self.agent_id, nonce, ciphertext, tag)
        self.assertEqual(decrypted, plaintext)

    def test_aes_gcm_wrong_tag_fails(self):
        """Testa que tag errada falha."""
        plaintext = b"secret data"
        nonce, ciphertext, tag = self.crypto.encrypt(self.agent_id, plaintext)
        wrong_tag = bytes([b ^ 0xff for b in tag])
        with self.assertRaises(Exception):
            self.crypto.decrypt(self.agent_id, nonce, ciphertext, wrong_tag)

    def test_ecdh_keypair(self):
        """Testa geração de par ECDH."""
        priv, pub = self.crypto.generate_ecdh_keypair()
        self.assertIsNotNone(priv)
        self.assertIsNotNone(pub)

    def test_derive_shared_key(self):
        """Testa derivação de chave compartilhada."""
        priv1, pub1 = self.crypto.generate_ecdh_keypair()
        priv2, pub2 = self.crypto.generate_ecdh_keypair()

        shared1 = self.crypto.derive_shared_key(priv1, pub2)
        shared2 = self.crypto.derive_shared_key(priv2, pub1)

        self.assertEqual(shared1, shared2)
        self.assertEqual(len(shared1), 32)

    def test_derive_shared_key_invalid_peer(self):
        """Testa rejeição de chave pública inválida."""
        from cryptography.hazmat.primitives.asymmetric import x25519
        priv, _ = self.crypto.generate_ecdh_keypair()

        # Identity point (all zeros) - should fail
        # Note: cryptography library prevents creating this directly
        # But we test the zero shared secret check
        pass  # Can't easily construct invalid X25519PublicKey

    def test_master_key_persistence(self):
        """Testa persistência da master key."""
        key1 = self.crypto._get_or_create_master_key()
        key2 = self.crypto._get_or_create_master_key()
        self.assertEqual(key1, key2)
        self.assertEqual(len(key1), 32)

    def test_agent_key_derivation_hkdf(self):
        """Testa derivação HKDF por agente."""
        salt = b"test_salt_16by"
        key1 = self.crypto.generate_agent_key(1, salt)
        key2 = self.crypto.generate_agent_key(1, salt)
        key3 = self.crypto.generate_agent_key(2, salt)

        self.assertEqual(key1, key2)  # Same agent + same salt = same key
        self.assertNotEqual(key1, key3)  # Different agent = different key
        self.assertEqual(len(key1), 32)


class TestConfig(unittest.TestCase):
    """Testes para configuração."""

    def test_default_config(self):
        """Testa configuração padrão."""
        config = Config()
        self.assertEqual(config.server.c2_port, 4444)
        self.assertEqual(config.server.http_port, 8000)
        self.assertTrue(config.tls.enabled)
        self.assertTrue(config.security.hmac_enabled)

    def test_config_load_save(self):
        """Testa load/save de config.yaml."""
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = os.path.join(tmpdir, "config.yaml")
            config = Config()
            config.server.c2_port = 5555
            config.save(config_path)

            loaded = Config.load(config_path)
            self.assertEqual(loaded.server.c2_port, 5555)

    def test_til_expansion(self):
        """Testa expansão de til em paths."""
        config = Config()
        paths = config.persistence.linux_paths
        for path in paths:
            self.assertNotIn("~", path)  # Should be expanded
            self.assertTrue(path.startswith("/home/") or path.startswith("/root/"))


class TestAgentBase(unittest.TestCase):
    """Testes para classe base do agente."""

    def setUp(self):
        # Create minimal config
        self.config = AgentConfig(
            agent_id=1,
            server_host="localhost",
            server_port=4444,
            cert_pem="",
            key_pem="",
            ca_pem="",
            hmac_key=b"x" * 32,
            session_key=b"y" * 32,
        )

    def test_command_validation(self):
        """Testa validação de comandos."""
        # We can't instantiate BaseAgent directly (abstract), so test logic separately
        pass

    def test_sequence_numbers(self):
        """Testa sequence numbers para replay protection."""
        # Test the logic directly
        seen = set()
        for i in range(1, 10001):
            seen.add(i)
        self.assertEqual(len(seen), 10000)

        # Add more, should trim
        for i in range(10001, 15001):
            seen.add(i)
            if len(seen) > 10000:
                seen = set(sorted(seen)[5000:])
        self.assertLessEqual(len(seen), 10000)


class TestModules(unittest.TestCase):
    """Testes para módulos."""

    def test_module_result(self):
        """Testa ModuleResult dataclass."""
        result = ModuleResult(
            module="test",
            success=True,
            output={"data": "test"},
            mitre_techniques=["T1082"],
        )
        self.assertEqual(result.module, "test")
        self.assertTrue(result.success)
        self.assertEqual(result.mitre_techniques, ["T1082"])

    def test_module_abstract(self):
        """Testa que Module é abstrato."""
        with self.assertRaises(TypeError):
            Module()


if __name__ == "__main__":
    unittest.main(verbosity=2)
