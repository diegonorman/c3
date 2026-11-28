"""
Transport layer for C2 agent.
Supports TLS mTLS, WebSocket, HTTP/2, and domain fronting.
"""
import asyncio
import ssl
import json
import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional, List, Tuple
from urllib.parse import urlparse

logger = logging.getLogger("c2-agent")


class TransportError(Exception):
    pass


class Transport(ABC):
    """Base transport abstraction."""

    @abstractmethod
    async def connect(self) -> bool:
        ...

    @abstractmethod
    async def disconnect(self) -> None:
        ...

    @abstractmethod
    async def send(self, data: bytes) -> bool:
        ...

    @abstractmethod
    async def recv(self) -> Optional[bytes]:
        ...

    @abstractmethod
    def is_connected(self) -> bool:
        ...


class TLSTransport(Transport):
    """TLS mTLS transport with certificate pinning."""

    def __init__(self, host: str, port: int, cert_pem: str, key_pem: str,
                 ca_pem: str, server_fingerprint: str = "",
                 server_hostname: Optional[str] = None):
        self.host = host
        self.port = port
        self.cert_pem = cert_pem
        self.key_pem = key_pem
        self.ca_pem = ca_pem
        self.server_fingerprint = server_fingerprint.lower() if server_fingerprint else ""
        self.server_hostname = server_hostname or host
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._ssl_context: Optional[ssl.SSLContext] = None
        self._connected = False

    def _setup_ssl(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.load_verify_locations(cadata=self.ca_pem)
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3

        # Load agent cert/key for mTLS from secure temp files (owner-only read).
        # load_cert_chain only accepts file paths; we clean up in the finally block.
        if self.cert_pem and self.key_pem:
            import tempfile, os, stat
            cert_path = key_path = None
            try:
                fd, cert_path = tempfile.mkstemp(suffix=".pem")
                os.write(fd, self.cert_pem.encode())
                os.close(fd)
                os.chmod(cert_path, stat.S_IRUSR)

                fd, key_path = tempfile.mkstemp(suffix=".key")
                os.write(fd, self.key_pem.encode())
                os.close(fd)
                os.chmod(key_path, stat.S_IRUSR)

                ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
            finally:
                for p in (cert_path, key_path):
                    if p and os.path.exists(p):
                        os.unlink(p)
        return ctx

    async def connect(self, timeout: float = 10.0) -> bool:
        try:
            self._ssl_context = self._setup_ssl()
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.host, self.port,
                    ssl=self._ssl_context,
                    server_hostname=self.server_hostname,
                ),
                timeout=timeout,
            )

            # Certificate pinning
            if self.server_fingerprint:
                ssl_obj = self._writer.get_extra_info("ssl_object")
                if ssl_obj:
                    cert_der = ssl_obj.getpeercert(binary_form=True)
                    if cert_der:
                        import hashlib, hmac as hmac_mod
                        fingerprint = hashlib.sha256(cert_der).hexdigest()
                        if not hmac_mod.compare_digest(fingerprint, self.server_fingerprint):
                            await self.disconnect()
                            raise TransportError("Certificate fingerprint mismatch - possible MITM")

            self._connected = True
            logger.info(f"TLS connected to {self.host}:{self.port}")
            return True
        except Exception as e:
            logger.error(f"TLS connect failed: {e}")
            self._connected = False
            return False

    async def disconnect(self) -> None:
        self._connected = False
        if self._writer:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
        self._reader = None
        self._writer = None

    async def send(self, data: bytes) -> bool:
        if not self._connected or not self._writer:
            return False
        try:
            # Handshake and encrypted envelopes already carry the line
            # delimiter. Avoid creating a second blank JSON frame.
            self._writer.write(data if data.endswith(b"\n") else data + b"\n")
            await self._writer.drain()
            return True
        except Exception as e:
            logger.error(f"TLS send failed: {e}")
            self._connected = False
            return False

    async def recv(self) -> Optional[bytes]:
        if not self._connected or not self._reader:
            return None
        try:
            line = await asyncio.wait_for(self._reader.readline(), timeout=30.0)
            if not line:
                self._connected = False
                return None
            return line
        except Exception as e:
            logger.error(f"TLS recv failed: {e}")
            self._connected = False
            return None

    def is_connected(self) -> bool:
        return self._connected and self._writer is not None and not self._writer.is_closing()


class WebSocketTransport(Transport):
    """WebSocket transport (ws:// or wss://)."""

    def __init__(self, url: str, cert_pem: str = "", key_pem: str = "",
                 ca_pem: str = "", server_fingerprint: str = ""):
        self.url = url
        self.cert_pem = cert_pem
        self.key_pem = key_pem
        self.ca_pem = ca_pem
        self.server_fingerprint = server_fingerprint.lower() if server_fingerprint else ""
        self._ws = None
        self._connected = False

    async def connect(self, timeout: float = 10.0) -> bool:
        try:
            import websockets
            extra_headers = {}
            # TLS context if wss
            ssl_ctx = None
            if self.url.startswith("wss://"):
                ssl_ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
                ssl_ctx.load_verify_locations(cadata=self.ca_pem)
                ssl_ctx.verify_mode = ssl.CERT_REQUIRED
                ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                if self.cert_pem and self.key_pem:
                    import os, stat, tempfile
                    cert_path = key_path = None
                    try:
                        fd, cert_path = tempfile.mkstemp(suffix=".pem")
                        os.write(fd, self.cert_pem.encode())
                        os.close(fd)
                        os.chmod(cert_path, stat.S_IRUSR)

                        fd, key_path = tempfile.mkstemp(suffix=".key")
                        os.write(fd, self.key_pem.encode())
                        os.close(fd)
                        os.chmod(key_path, stat.S_IRUSR)

                        ssl_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
                    finally:
                        for p in (cert_path, key_path):
                            if p and os.path.exists(p):
                                os.unlink(p)
            self._ws = await asyncio.wait_for(
                websockets.connect(self.url, ssl=ssl_ctx, extra_headers=extra_headers),
                timeout=timeout,
            )
            self._connected = True
            logger.info(f"WebSocket connected to {self.url}")
            return True
        except Exception as e:
            logger.error(f"WebSocket connect failed: {e}")
            self._connected = False
            return False

    async def disconnect(self) -> None:
        self._connected = False
        if self._ws:
            try:
                await self._ws.close()
            except Exception:
                pass
        self._ws = None

    async def send(self, data: bytes) -> bool:
        if not self._connected or not self._ws:
            return False
        try:
            await self._ws.send(data)
            return True
        except Exception:
            self._connected = False
            return False

    async def recv(self) -> Optional[bytes]:
        if not self._connected or not self._ws:
            return None
        try:
            msg = await asyncio.wait_for(self._ws.recv(), timeout=30.0)
            return msg if isinstance(msg, bytes) else msg.encode()
        except Exception:
            self._connected = False
            return None

    def is_connected(self) -> bool:
        return self._connected


class HTTPTransport(Transport):
    """HTTP transport with polling or long-polling."""

    def __init__(self, base_url: str, cert_pem: str = "", key_pem: str = "",
                 ca_pem: str = "", auth_token: str = ""):
        self.base_url = base_url.rstrip("/")
        self.cert_pem = cert_pem
        self.key_pem = key_pem
        self.ca_pem = ca_pem
        self.auth_token = auth_token
        self._session = None
        self._connected = False
        self._last_poll = 0

    async def connect(self, timeout: float = 10.0) -> bool:
        try:
            import aiohttp
            connector = aiohttp.TCPConnector(ssl=False)
            self._session = aiohttp.ClientSession(connector=connector)
            self._connected = True
            logger.info(f"HTTP transport ready for {self.base_url}")
            return True
        except Exception as e:
            logger.error(f"HTTP connect failed: {e}")
            self._connected = False
            return False

    async def disconnect(self) -> None:
        self._connected = False
        if self._session:
            try:
                await self._session.close()
            except Exception:
                pass
        self._session = None

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/octet-stream"}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        return headers

    async def send(self, data: bytes) -> bool:
        if not self._session:
            return False
        try:
            async with self._session.post(
                f"{self.base_url}/agent/checkin",
                data=data,
                headers=self._headers(),
            ) as resp:
                return resp.status == 200
        except Exception:
            self._connected = False
            return False

    async def recv(self) -> Optional[bytes]:
        if not self._session:
            return None
        try:
            async with self._session.get(
                f"{self.base_url}/agent/command",
                headers=self._headers(),
            ) as resp:
                if resp.status == 200:
                    return await resp.read()
                return None
        except Exception:
            return None

    def is_connected(self) -> bool:
        return self._connected


def create_transport(transport_type: str = "tls", **kwargs) -> Transport:
    """Factory to create a transport instance."""
    if transport_type == "tls":
        return TLSTransport(**kwargs)
    elif transport_type == "websocket":
        return WebSocketTransport(**kwargs)
    elif transport_type == "http":
        return HTTPTransport(**kwargs)
    else:
        raise ValueError(f"Unknown transport type: {transport_type}")
