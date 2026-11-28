"""
Crypto module for C2: TLS mutual auth, HMAC, key exchange, certificate management.
"""
import os
import ssl
import hmac
import hashlib
import secrets
import base64
from pathlib import Path
from typing import Tuple, Optional, Dict
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
import datetime
import ipaddress
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _server_san(hostname: str):
    """Use an IP SAN for IP addresses and a DNS SAN for hostnames."""
    try:
        return x509.IPAddress(ipaddress.ip_address(hostname))
    except ValueError:
        return x509.DNSName(hostname)


class CryptoManager:
    """Gerencia criptografia para C2: TLS, HMAC, symmetric encryption, certs."""

    def __init__(self, cert_dir: str = "certs"):
        self.cert_dir = Path(cert_dir)
        self.cert_dir.mkdir(exist_ok=True)
        self._agent_keys: Dict[int, bytes] = {}  # agent_id -> HMAC key
        self._session_keys: Dict[int, bytes] = {}  # agent_id -> AES key

    # ==================== CERTIFICATE MANAGEMENT ====================

    def generate_ca(self, ca_name: str = "C2-CA") -> Tuple[rsa.RSAPrivateKey, x509.Certificate]:
        """Gera CA auto-assinada."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, ca_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "C2 Framework"),
        ])

        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)
        ).add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        ).add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ), critical=True
        ).add_extension(
            x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False
        ).sign(private_key, hashes.SHA256())

        return private_key, cert

    def generate_cert(self, ca_key: rsa.RSAPrivateKey, ca_cert: x509.Certificate,
                      hostname: str, is_server: bool = True,
                      agent_id: int = None) -> Tuple[rsa.RSAPrivateKey, x509.Certificate]:
        """Gera certificado assinado pela CA."""
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()

        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, hostname if is_server else f"agent-{agent_id}"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "C2 Framework"),
        ])

        san = x509.SubjectAlternativeName([_server_san(hostname)])

        builder = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            ca_cert.subject
        ).public_key(
            public_key
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        ).not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)
        ).add_extension(
            san, critical=False
        ).add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False
        ).add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )

        if is_server:
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ), critical=True
            ).add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=True
            )
        else:
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ), critical=True
            ).add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=True
            )

        cert = builder.sign(ca_key, hashes.SHA256())
        return private_key, cert

    # Explicit names used by setup_pki.py and older callers. Keep these as
    # thin adapters so certificate generation has one implementation only.
    def generate_server_cert(self, ca_key, ca_cert, hostname):
        return self.generate_cert(ca_key, ca_cert, hostname, is_server=True)

    def generate_client_cert(self, ca_key, ca_cert, agent_id):
        return self.generate_cert(ca_key, ca_cert, f"agent-{agent_id}", is_server=False, agent_id=agent_id)

    def generate_ecdh_keypair(self) -> Tuple[x25519.X25519PrivateKey, x25519.X25519PublicKey]:
        """Gera par de chaves X25519 para ECDH."""
        private = x25519.X25519PrivateKey.generate()
        return private, private.public_key()

    # ==================== HMAC & SYMMETRIC ====================

    def derive_hmac_key(self, agent_id: int, shared_secret: bytes) -> bytes:
        """Deriva chave HMAC a partir do segredo compartilhado."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"c2-hmac-{agent_id}".encode(),
        ).derive(shared_secret)

    def derive_session_key(self, agent_id: int, shared_secret: bytes) -> bytes:
        """Deriva chave de sessão AES a partir do segredo compartilhado."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"c2-session-{agent_id}".encode(),
        ).derive(shared_secret)

    def encrypt_aes_gcm(self, key: bytes, plaintext: bytes, nonce: bytes = None) -> Tuple[bytes, bytes, bytes]:
        """AES-256-GCM encryption. Returns (nonce, ciphertext, tag)."""
        if nonce is None:
            nonce = secrets.token_bytes(12)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        return nonce, ciphertext, encryptor.tag

    def decrypt_aes_gcm(self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        """AES-256-GCM decryption."""
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

    def sign_hmac(self, key: bytes, data: bytes) -> str:
        """HMAC-SHA256 signature."""
        return hmac.new(key, data, hashlib.sha256).hexdigest()

    def verify_hmac(self, key: bytes, data: bytes, signature: str) -> bool:
        """Verify HMAC-SHA256."""
        expected = self.sign_hmac(key, data)
        return hmac.compare_digest(expected, signature)

    # ==================== FILE OPERATIONS ====================

    def save_key(self, key: rsa.RSAPrivateKey, path: Path):
        """Salva chave privada em PEM."""
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        path.write_bytes(pem)

    def save_cert(self, cert: x509.Certificate, path: Path):
        """Salva certificado em PEM."""
        pem = cert.public_bytes(serialization.Encoding.PEM)
        path.write_bytes(pem)

    def save_cert_key(self, cert, key, cert_path, key_path, password=None):
        """Save a certificate and its private key using the setup-pki API."""
        cert_path = Path(cert_path)
        key_path = Path(key_path)
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        encryption = (
            serialization.BestAvailableEncryption(password)
            if password else serialization.NoEncryption()
        )
        key_path.write_bytes(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption,
        ))

    def load_key(self, path: Path) -> rsa.RSAPrivateKey:
        """Carrega chave privada de PEM."""
        pem = path.read_bytes()
        return serialization.load_pem_private_key(pem, password=None)

    def load_cert(self, path: Path) -> x509.Certificate:
        """Carrega certificado de PEM."""
        pem = path.read_bytes()
        return x509.load_pem_x509_certificate(pem)

    def compute_fingerprint(self, cert: x509.Certificate) -> str:
        """Computa SHA-256 fingerprint do certificado (DER)."""
        der = cert.public_bytes(serialization.Encoding.DER)
        return hashlib.sha256(der).hexdigest()

    def calculate_fingerprint(self, cert: x509.Certificate) -> str:
        """Backward-compatible alias used by PKI setup and deployment tools."""
        return self.compute_fingerprint(cert)

    # ==================== LEGACY API (test compatibility) ====================

    def _get_or_create_master_key(self) -> bytes:
        if not hasattr(self, "_master_key"):
            self._master_key = secrets.token_bytes(32)
        return self._master_key

    def _agent_keys_for(self, agent_id: int, salt: bytes) -> Tuple[bytes, bytes]:
        if not hasattr(self, "_agent_key_cache"):
            self._agent_key_cache: Dict[int, Tuple[bytes, bytes]] = {}
        if agent_id not in self._agent_key_cache:
            master = self._get_or_create_master_key()
            session_key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=salt, info=b"c2-session",
            ).derive(master + agent_id.to_bytes(4, "big"))
            hmac_key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=salt, info=b"c2-hmac",
            ).derive(master + agent_id.to_bytes(4, "big"))
            self._agent_key_cache[agent_id] = (session_key, hmac_key)
        return self._agent_key_cache[agent_id]

    def encrypt(self, agent_id: int, plaintext: bytes):
        """Legacy: encrypt for agent. Returns (nonce, ciphertext, tag)."""
        session_key, _ = self._agent_keys_for(agent_id, b"test_salt_16by")
        return self.encrypt_aes_gcm(session_key, plaintext)

    def decrypt(self, agent_id: int, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
        """Legacy: decrypt for agent."""
        session_key, _ = self._agent_keys_for(agent_id, b"test_salt_16by")
        return self.decrypt_aes_gcm(session_key, nonce, ciphertext, tag)

    def sign_message(self, agent_id: int, message: bytes, seq: int = 0) -> str:
        """Legacy: HMAC sign with sequence number."""
        _, hmac_key = self._agent_keys_for(agent_id, b"test_salt_16by")
        signed_data = message + seq.to_bytes(8, "big")
        return hmac.new(hmac_key, signed_data, hashlib.sha256).hexdigest()

    def verify_message(self, agent_id: int, message: bytes, signature: str, seq: int = 0) -> bool:
        """Legacy: HMAC verify with sequence number."""
        expected = self.sign_message(agent_id, message, seq)
        if not hmac.compare_digest(expected, signature):
            return False
        # Track seen sequences for replay protection
        if not hasattr(self, "_seen_seqs"):
            self._seen_seqs: set = set()
        if seq in self._seen_seqs:
            return False
        self._seen_seqs.add(seq)
        return True

    def generate_agent_key(self, agent_id: int, salt: bytes) -> bytes:
        """Legacy: derive per-agent session key."""
        session_key, _ = self._agent_keys_for(agent_id, salt)
        return session_key

    def derive_shared_key(self, priv, pub) -> bytes:
        """Legacy: ECDH shared secret from keypair."""
        if hasattr(priv, "exchange"):
            shared = priv.exchange(pub)
        else:
            shared = priv.public_key().exchange(pub)
        raw = shared if isinstance(shared, bytes) else shared.public_bytes_raw() if hasattr(shared, 'public_bytes_raw') else bytes(shared)
        if raw == b"\x00" * 32:
            raise ValueError("Invalid ECDH shared secret")
        return raw


# Instância global para compatibilidade
CRYPTO = CryptoManager()


def verify_ca_cert(ca_cert: x509.Certificate) -> list[str]:
    """Valida certificado da CA. Retorna lista de warnings."""
    warnings = []

    # BasicConstraints CA=True
    try:
        bc = ca_cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        if not bc.ca:
            warnings.append("CA: BasicConstraints.ca != True")
        # cryptography exposes this as ``path_length``. Keep the fallback for
        # older releases so PKI verification remains portable.
        path_length = getattr(bc, "path_length", getattr(bc, "path_length_constraint", None))
        if path_length is not None:
            warnings.append(f"CA: path_length={path_length}")
    except x509.ExtensionNotFound:
        warnings.append("CA: FALTA BasicConstraints (obrigatório)")

    # KeyUsage: key_cert_sign + crl_sign
    try:
        ku = ca_cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if not ku.key_cert_sign:
            warnings.append("CA: KeyUsage.key_cert_sign != True")
        if not ku.crl_sign:
            warnings.append("CA: KeyUsage.crl_sign != True")
        if ku.digital_signature or ku.key_encipherment:
            warnings.append("CA: KeyUsage tem flags de entidade final")
    except x509.ExtensionNotFound:
        warnings.append("CA: FALTA KeyUsage (obrigatório)")

    # SubjectKeyIdentifier
    try:
        ski = ca_cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
        if not ski.digest:
            warnings.append("CA: SubjectKeyIdentifier presente mas vazio")
    except x509.ExtensionNotFound:
        warnings.append("CA: FALTA SubjectKeyIdentifier (obrigatório)")

    # Validade
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_not_after = getattr(ca_cert, 'not_valid_after_utc', ca_cert.not_valid_after)
    if ca_not_after.tzinfo is None:
        ca_not_after = ca_not_after.replace(tzinfo=datetime.timezone.utc)
    if ca_not_after < now:
        warnings.append(f"CA: EXPIRADA em {ca_not_after}")
    elif (ca_not_after - now).days < 30:
        warnings.append(f"CA: Expira em {(ca_not_after - now).days} dias")

    return warnings


def verify_signed_cert(cert: x509.Certificate, ca_cert: x509.Certificate, expected_san: str = None, is_server: bool = True) -> list[str]:
    """Valida certificado assinado pela CA. Retorna lista de warnings."""
    warnings = []

    # AKI aponta para CA SKI
    try:
        aki = cert.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value
        ca_ski = ca_cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
        if aki.key_identifier != ca_ski.digest:
            warnings.append(f"{'Server' if is_server else 'Agent'}: AKI não corresponde ao SKI da CA")
    except x509.ExtensionNotFound:
        warnings.append(f"{'Server' if is_server else 'Agent'}: FALTA AuthorityKeyIdentifier (obrigatório)")

    # SKI próprio
    try:
        ski = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value
        if not ski.digest:
            warnings.append(f"{'Server' if is_server else 'Agent'}: SubjectKeyIdentifier presente mas vazio")
    except x509.ExtensionNotFound:
        warnings.append(f"{'Server' if is_server else 'Agent'}: FALTA SubjectKeyIdentifier (obrigatório)")

    # KeyUsage
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        if is_server:
            if not ku.digital_signature:
                warnings.append("Server: KeyUsage.digital_signature != True")
            if not ku.key_encipherment:
                warnings.append("Server: KeyUsage.key_encipherment != True")
            if ku.key_cert_sign or ku.crl_sign:
                warnings.append("Server: KeyUsage tem flags de CA (key_cert_sign/crl_sign)")
        else:
            if not ku.digital_signature:
                warnings.append("Agent: KeyUsage.digital_signature != True")
            if not ku.key_encipherment:
                warnings.append("Agent: KeyUsage.key_encipherment != True")
            if ku.key_cert_sign or ku.crl_sign:
                warnings.append("Agent: KeyUsage tem flags de CA (key_cert_sign/crl_sign)")
    except x509.ExtensionNotFound:
        warnings.append(f"{'Server' if is_server else 'Agent'}: FALTA KeyUsage (obrigatório)")

    # ExtendedKeyUsage
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        expected_oid = x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if is_server else x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH
        if expected_oid not in eku:
            warnings.append(f"{'Server' if is_server else 'Agent'}: ExtendedKeyUsage não contém {'SERVER_AUTH' if is_server else 'CLIENT_AUTH'}")
    except x509.ExtensionNotFound:
        warnings.append(f"{'Server' if is_server else 'Agent'}: FALTA ExtendedKeyUsage (obrigatório)")

    # SAN (servidor)
    if is_server and expected_san:
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            expected = _server_san(expected_san)
            if expected not in san:
                warnings.append(f"Server: SAN não contém {expected} (hostname={expected_san})")
        except x509.ExtensionNotFound:
            warnings.append("Server: FALTA SubjectAlternativeName (obrigatório para servidor)")

    # Validade
    now = datetime.datetime.now(datetime.timezone.utc)
    cert_not_after = getattr(cert, 'not_valid_after_utc', cert.not_valid_after)
    if cert_not_after.tzinfo is None:
        cert_not_after = cert_not_after.replace(tzinfo=datetime.timezone.utc)
    if cert_not_after < now:
        warnings.append(f"{'Server' if is_server else 'Agent'}: EXPIRADO em {cert_not_after}")
    elif (cert_not_after - now).days < 7:
        warnings.append(f"{'Server' if is_server else 'Agent'}: Expira em {(cert_not_after - now).days} dias")

    # Verifica assinatura pela CA
    try:
        ca_public_key = ca_cert.public_key()
        ca_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception as e:
        warnings.append(f"{'Server' if is_server else 'Agent'}: Assinatura inválida pela CA: {e}")

    return warnings


def verify_pki(cert_dir: str, hostname: str) -> Tuple[bool, list[str]]:
    """Verifica toda a PKI no diretório. Retorna (ok, warnings)."""
    cert_dir = Path(cert_dir)
    all_warnings = []

    # CA
    ca_cert = x509.load_pem_x509_certificate((cert_dir / "ca.pem").read_bytes())
    all_warnings.extend(verify_ca_cert(ca_cert))

    # Server
    server_cert = x509.load_pem_x509_certificate((cert_dir / "server.pem").read_bytes())
    all_warnings.extend(verify_signed_cert(server_cert, ca_cert, expected_san=hostname, is_server=True))

    # Agents
    agents_dir = cert_dir / "agents"
    if agents_dir.exists():
        for agent_pem in sorted(agents_dir.glob("*.pem")):
            agent_cert = x509.load_pem_x509_certificate(agent_pem.read_bytes())
            all_warnings.extend(verify_signed_cert(agent_cert, ca_cert, is_server=False))

    # Separa erros de warnings
    errors = [w for w in all_warnings if w.startswith(("CA: FALTA", "Server: FALTA", "Agent: FALTA", "Fingerprint MISMATCH", "Assinatura inválida", "EXPIRAD"))]
    warnings_only = [w for w in all_warnings if w not in errors]

    if errors:
        return False, errors + warnings_only
    return True, warnings_only
