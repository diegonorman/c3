#!/usr/bin/env python3
"""
C2 Framework - C2 Async Server (TLS mTLS)
Handles agent connections, command dispatch, session logging.
"""
import asyncio
import json
import logging
import os
import signal
import ssl
import sys
import time
import argparse
from pathlib import Path
from typing import Dict, Optional

sys.path.insert(0, str(Path(__file__).parent))

# stdlib
from config import CONFIG
from crypto import CRYPTO
from audit_log import audit, get_audit_log
from command_bus import (claim_next, complete as complete_command,
                         enqueue as enqueue_command,
                         get_agent_seq, set_agent_seq)
from rate_limiter import RateLimiter
# third-party
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from agent.core.crypto import AgentCrypto
import aiohttp

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("c2-server")


class C2Server:
    """Async C2 server with mTLS, ECDH key exchange, command dispatch."""

    def __init__(self, host: str = "0.0.0.0", port: int = 4444,
                 cert_file: str = "certs/server.pem", key_file: str = "certs/server.key",
                 ca_file: str = "certs/ca.pem", password: bytes = None,
                 dashboard_url: str = "http://127.0.0.1:8080",
                 per_agent_rate: float = 10.0, per_agent_burst: int = 20,
                 global_rate: float = 100.0, global_burst: int = 200,
                 healthcheck_port: int = 0):
        self.host = host
        self.port = port
        self.cert_file = Path(cert_file)
        self.key_file = Path(key_file)
        self.ca_file = Path(ca_file)
        self.password = password
        self.dashboard_url = dashboard_url
        self.dashboard_token = os.environ.get("DASHBOARD_INTERNAL_TOKEN", "")
        if not self.dashboard_token:
            logger.warning("DASHBOARD_INTERNAL_TOKEN is not configured; dashboard callbacks must be loopback-only")
        self.healthcheck_port = healthcheck_port
        self._healthcheck_task: Optional[asyncio.Task] = None
        self._start_time = time.time()

        self.ssl_context: Optional[ssl.SSLContext] = None
        self.agents: Dict[int, Dict] = {}
        self.command_queues: Dict[int, asyncio.Queue] = {}
        self._agent_tasks: Dict[int, asyncio.Task] = {}  # agent_id -> _process_agent task
        self._agent_writers: Dict[int, asyncio.StreamWriter] = {}  # agent_id -> old writer
        self._running = False
        self._server = None
        self._dashboard_task: Optional[asyncio.Task] = None
        self._rate_limiter = RateLimiter(
            per_agent_rate=per_agent_rate,
            per_agent_burst=per_agent_burst,
            global_rate=global_rate,
            global_burst=global_burst,
        )
        self._cleanup_task: Optional[asyncio.Task] = None

    def _dashboard_headers(self) -> Dict[str, str]:
        return {"X-Internal-Token": self.dashboard_token} if self.dashboard_token else {}

    def _remove_agent(self, agent_id: int) -> None:
        """Remove a disconnected agent from the live fleet state."""
        self.agents.pop(agent_id, None)
        self.command_queues.pop(agent_id, None)

    async def start(self):
        """Start the server."""
        self._setup_ssl()
        self._running = True

        self._server = await asyncio.start_server(
            self._handle_client,
            self.host, self.port,
            ssl=self.ssl_context,
            limit=16 * 1024 * 1024,
        )

        self._dashboard_task = asyncio.create_task(self._push_agents_to_dashboard())
        self._cleanup_task = asyncio.create_task(self._periodic_cleanup())

        # Start localhost-only healthcheck server for orchestration / monitoring
        if self.healthcheck_port > 0:
            self._healthcheck_task = asyncio.create_task(self._run_healthcheck())

        logger.info(f"[+] C2 Server listening on {self.host}:{self.port} (mTLS)")
        if self.healthcheck_port:
            logger.info(f"[+] Healthcheck on 127.0.0.1:{self.healthcheck_port}")
        async with self._server:
            await self._server.serve_forever()

    def _setup_ssl(self):
        """Create SSL context for mutual TLS."""
        self.ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        self.ssl_context.load_cert_chain(
            str(self.cert_file), str(self.key_file), password=self.password
        )
        self.ssl_context.load_verify_locations(str(self.ca_file))
        self.ssl_context.verify_mode = ssl.CERT_REQUIRED
        self.ssl_context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ssl_context.set_ciphers('ECDHE+AESGCM:ECDHE+CHACHA20')

    async def _run_healthcheck(self):
        """Run a localhost-only HTTP healthcheck endpoint."""
        from aiohttp import web
        app = web.Application()
        app.router.add_get("/health", self._healthcheck_handler)

        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", self.healthcheck_port)
        await site.start()
        logger.debug(f"Healthcheck server started on 127.0.0.1:{self.healthcheck_port}")

        while self._running:
            await asyncio.sleep(1)
        await runner.cleanup()

    async def _healthcheck_handler(self, request):
        """Return 200 OK with basic server state."""
        active_agents = sum(1 for a in self.agents.values() if a.get("status") == "active")
        return web.json_response({
            "status": "ok",
            "uptime_seconds": round(time.time() - self._start_time, 1),
            "agents_total": len(self.agents),
            "agents_active": active_agents,
        })

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Handle incoming agent connection."""
        peer = writer.get_extra_info('peername')
        agent_id = None
        try:
            logger.info(f"[+] New connection from {peer}")

            # Read handshake
            line = await reader.readline()
            if not line:
                return

            handshake = json.loads(line.decode())
            if handshake.get("type") != "handshake":
                logger.warning("Invalid handshake type")
                return

            agent_id = handshake.get("agent_id")
            try:
                agent_id = int(agent_id)
            except (TypeError, ValueError):
                agent_id = None
            if not agent_id or agent_id < 1:
                logger.warning("Missing agent_id in handshake")
                return

            # Check if agent is already connected (reconnection)
            if agent_id in self.agents:
                logger.info(f"Agent {agent_id} reconnecting, closing old connection")
                # Cancel the old _process_agent task so it stops consuming the dead connection
                old_task = self._agent_tasks.pop(agent_id, None)
                if old_task and not old_task.done():
                    old_task.cancel()
                    try:
                        await old_task
                    except asyncio.CancelledError:
                        pass
                # Close the old writer to unblock any pending readline()
                old_writer = self._agent_writers.pop(agent_id, None)
                if old_writer and not old_writer.is_closing():
                    old_writer.close()
                    await old_writer.wait_closed()

            # ECDH key exchange
            agent_ecdh_hex = handshake.get("ecdh_public")
            if not agent_ecdh_hex:
                logger.warning("Missing ECDH public key")
                return

            # Generate server ECDH keypair
            server_private, server_public = CRYPTO.generate_ecdh_keypair()

            # Derive shared session key
            peer_public = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(agent_ecdh_hex))
            shared = server_private.exchange(peer_public)

            if shared == b'\x00' * 32:
                logger.error("Invalid ECDH shared secret")
                return

            session_key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=None, info=b"c2-session",
            ).derive(shared)
            hmac_key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=None, info=b"c2-hmac",
            ).derive(shared)

            # Store agent info
            self.agents[agent_id] = {
                "agent_id": agent_id,
                "platform": handshake.get("platform", "unknown"),
                "hostname": handshake.get("hostname", "unknown"),
                "username": handshake.get("username", "unknown"),
                "ip": peer[0],
                "connected": time.time(),
                "last_seen": time.time(),
                "status": "active",
                "capabilities": handshake.get("capabilities", {}),
                "session_key": session_key,
                "hmac_key": hmac_key,
            }
            # Register the writer before sending the welcome message. A stale
            # reconnect must not be allowed to mark this newer connection as
            # disconnected in its finally block.
            self._agent_writers[agent_id] = writer
            self.command_queues[agent_id] = asyncio.Queue()

            # Audit: agent connected
            await audit(
                action="agent_connected",
                operator="system",
                agent_id=agent_id,
                details={
                    "platform": handshake.get("platform", "unknown"),
                    "hostname": handshake.get("hostname", "unknown"),
                    "ip": peer[0],
                },
            )

            # Send handshake ACK with server ECDH public
            ack = {
                "type": "handshake_ack",
                "agent_id": agent_id,
                "ecdh_public": server_public.public_bytes_raw().hex(),
            }
            writer.write((json.dumps(ack) + "\n").encode())
            await writer.drain()

            logger.info(f"[+] Agent {agent_id} connected: {handshake.get('platform')}@{peer[0]}")

            # Create crypto instance for welcome message (shared with _process_agent)
            crypto = AgentCrypto(agent_id=agent_id, session_key=session_key, hmac_key=hmac_key)
            agent_info = self.agents[agent_id]
            agent_info["_crypto"] = crypto

            # Send welcome message to verify channel works
            welcome = {
                "type": "welcome",
                "agent_id": agent_id,
                "message": "Connection established",
                "timestamp": time.time(),
            }
            agent_info = self.agents[agent_id]
            seq = agent_info.get("_seq", 0) + 1
            agent_info["_seq"] = seq
            plaintext = json.dumps(welcome, separators=(",", ":")).encode()
            nonce, ciphertext, tag = crypto.encrypt(plaintext)
            hmac_sig = crypto.sign(plaintext, seq)
            envelope = {
                "v": 2,
                "aid": agent_id,
                "ts": time.time(),
                "seq": seq,
                "nonce": nonce.hex(),
                "ct": ciphertext.hex(),
                "tag": tag.hex(),
                "hmac": hmac_sig,
            }
            writer.write((json.dumps(envelope, separators=(",", ":")) + "\n").encode())
            await writer.drain()
            logger.info(f"Sent welcome to agent {agent_id} (seq={seq})")

            # Dashboard synchronization already runs as one background task
            # started by start(). Do not await the infinite periodic loop here:
            # doing so prevents this connection from reaching _process_agent.
            await self._push_agents_snapshot()

            # Process commands from this agent
            task = asyncio.create_task(self._process_agent(agent_id, reader, writer))
            self._agent_tasks[agent_id] = task
            self._agent_writers[agent_id] = writer
            try:
                await task
            except asyncio.CancelledError:
                pass

        except json.JSONDecodeError:
            logger.error("Invalid JSON in handshake")
        except Exception as e:
            logger.error(f"Agent {agent_id} error: {e}")
        finally:
            is_current_connection = (
                agent_id is not None and self._agent_writers.get(agent_id) is writer
            )
            if is_current_connection:
                self._agent_tasks.pop(agent_id, None)
                self._agent_writers.pop(agent_id, None)
            if is_current_connection and agent_id in self.agents:
                self._remove_agent(agent_id)
                await self._push_agents_to_dashboard()
                logger.info(f"[-] Agent {agent_id} disconnected and removed from fleet")
            elif agent_id:
                logger.debug("Ignoring stale connection cleanup for agent %s", agent_id)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _send_envelope(self, agent_id: int, agent: Dict, crypto, writer, message: Dict):
        """Encrypt, sign, and send a JSON message as a secure envelope."""
        seq = agent.get("_seq", 0) + 1
        agent["_seq"] = seq
        set_agent_seq(agent_id, seq)
        plaintext = json.dumps(message, separators=(",", ":")).encode()
        nonce, ciphertext, tag = crypto.encrypt(plaintext)
        hmac_sig = crypto.sign(plaintext, seq)
        envelope = {
            "v": 2,
            "aid": agent_id,
            "ts": time.time(),
            "seq": seq,
            "nonce": nonce.hex(),
            "ct": ciphertext.hex(),
            "tag": tag.hex(),
            "hmac": hmac_sig,
        }
        writer.write((json.dumps(envelope, separators=(",", ":")) + "\n").encode())
        await writer.drain()

    async def _process_agent(self, agent_id: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Process commands from a connected agent."""
        agent = self.agents[agent_id]

        # Initialize sequence from persistent storage (replay protection across restarts)
        seq = get_agent_seq(agent_id)
        agent["_seq"] = seq

        # Reuse the same AgentCrypto instance created in _handle_client so the
        # nonce counter is monotonic across the welcome message and subsequent
        # command/ping/ack envelopes.
        crypto = agent.get("_crypto")
        if crypto is None:
            crypto = AgentCrypto(agent_id=agent_id,
                                 session_key=agent["session_key"],
                                 hmac_key=agent["hmac_key"])
            agent["_crypto"] = crypto

        while self._running:
            try:
                # Send any queued commands first
                command = None
                try:
                    command = self.command_queues[agent_id].get_nowait()
                except asyncio.QueueEmpty:
                    command = claim_next(agent_id)

                if command is not None:
                    # Rate limit check (non-blocking)
                    if not await self._rate_limiter.check(agent_id):
                        logger.warning(f"Rate limit exceeded for agent {agent_id}, requeueing command")
                        self.command_queues[agent_id].put_nowait(command)
                        await asyncio.sleep(0.1)
                        continue

                    # Encrypt and send command
                    await self._send_envelope(agent_id, agent, crypto, writer, command)
                    logger.info(f"Command sent to agent {agent_id}: {command.get('action')}")

                # If no queued commands, send heartbeat ping to keep connection alive
                try:
                    ping = {
                        "type": "ping",
                        "agent_id": agent_id,
                        "timestamp": time.time(),
                    }
                    await self._send_envelope(agent_id, agent, crypto, writer, ping)
                except Exception as e:
                    logger.error(f"Send ping failed: {e}")
                    break

                line = await asyncio.wait_for(reader.readline(), timeout=30.0)
                if not line:
                    break

                # Parse envelope
                envelope = json.loads(line.decode())
                payload = bytes.fromhex(envelope["ct"])
                nonce = bytes.fromhex(envelope["nonce"])
                tag = bytes.fromhex(envelope["tag"])
                hmac_sig = envelope["hmac"]
                seq_recv = envelope.get("seq", 0)

                # Decrypt FIRST (HMAC is computed over plaintext)
                plaintext = crypto.decrypt(nonce, payload, tag)

                # Verify HMAC on plaintext
                if not crypto.verify(plaintext, hmac_sig, seq_recv):
                    logger.warning(f"HMAC failed for agent {agent_id}")
                    continue

                message = json.loads(plaintext.decode())
                logger.debug(f"Server received message from agent {agent_id}: type={message.get('type')}")

                msg_type = message.get("type")

                if msg_type == "heartbeat":
                    agent["last_seen"] = time.time()
                    agent["status"] = "active"
                    ack = {
                        "type": "heartbeat_ack",
                        "agent_id": agent_id,
                        "timestamp": time.time(),
                    }
                    await self._send_envelope(agent_id, agent, crypto, writer, ack)

                elif msg_type == "response":
                    # Handle command response — forward result to dashboard so
                    # /api/command wait_for_result() can retrieve it.
                    cmd_id = message.get("cmd_id")
                    if cmd_id:
                        agent_info = self.agents.get(agent_id, {})
                        result_payload = {
                            "cmd_id": cmd_id,
                            "agent_id": agent_id,
                            "result": message.get("result", {}),
                            "timestamp": message.get("timestamp", time.time()),
                        }
                        complete_command(cmd_id, result_payload["result"])
                        try:
                            async with aiohttp.ClientSession() as session:
                                async with session.post(
                                    f"{self.dashboard_url}/internal/agent/result",
                                    json=result_payload,
                                    headers=self._dashboard_headers(),
                                    timeout=aiohttp.ClientTimeout(total=5),
                                ) as response:
                                    await response.read()
                        except Exception:
                            # Dashboard may be down; result is not critical for C2 operation.
                            logger.debug(f"Could not forward result {cmd_id} to dashboard")

                elif msg_type == "key_rotation":
                    # Key rotation request
                    peer_hex = message.get("ecdh_public")
                    if peer_hex:
                        peer_public = x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(peer_hex))
                        new_shared = server_private.exchange(peer_public)
                        new_session = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"c2-session").derive(new_shared)
                        new_hmac = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"c2-hmac").derive(new_shared)
                        agent["session_key"] = new_session
                        agent["hmac_key"] = new_hmac

                        ack = {"type": "key_rotation_ack", "agent_id": agent_id, "ecdh_public": server_public.public_bytes_raw().hex()}
                        await self._send_envelope(agent_id, agent, crypto, writer, ack)

                        await audit(
                            action="key_rotation",
                            operator="system",
                            agent_id=agent_id,
                            details={"new_session_key_len": len(new_session)},
                        )

                elif msg_type == "disconnect":
                    await audit(
                        action="agent_disconnected",
                        operator="system",
                        agent_id=agent_id,
                        details={"reason": "client_initiated"},
                    )
                    break

            except asyncio.TimeoutError:
                # Send ping or just continue
                continue
            except Exception as e:
                logger.error(f"Process agent {agent_id} error: {e}")
                break

    async def _push_agents_to_dashboard(self):
        """Periodically push agent list to dashboard."""
        while self._running:
            try:
                # Never serialize session keys, HMAC keys, or crypto objects to the dashboard.
                # They are binary secrets and also make the JSON request fail.
                dashboard_agents = {
                    agent_id: {
                        key: value
                        for key, value in agent.items()
                        if key not in {"session_key", "hmac_key", "_crypto"}
                    }
                    for agent_id, agent in self.agents.items()
                }
                async with aiohttp.ClientSession() as session:
                    async with session.post(
                        f"{self.dashboard_url}/internal/agent/bulk_update",
                        json={"agents": dashboard_agents},
                        headers=self._dashboard_headers(),
                        timeout=aiohttp.ClientTimeout(total=5),
                    ) as response:
                        if response.status >= 400:
                            logger.warning("Dashboard rejected agent sync: HTTP %s", response.status)
                        await response.read()
            except Exception as e:
                logger.warning(f"Dashboard sync failed: {e}")
            await asyncio.sleep(10)

    async def _periodic_cleanup(self):
        """Periodic cleanup of stale rate limiter buckets and dead agents."""
        while self._running:
            try:
                await asyncio.sleep(300)  # 5 minutes
                # Cleanup stale rate limiter buckets
                removed = self._rate_limiter.cleanup_stale(max_age=3600)
                if removed:
                    logger.debug(f"Cleaned up {removed} stale rate limiter buckets")
                # Cleanup disconnected agents older than 1 hour
                now = time.time()
                stale_agents = [
                    aid for aid, a in self.agents.items()
                    if a.get("status") == "disconnected" and now - a.get("last_seen", 0) > 3600
                ]
                for aid in stale_agents:
                    del self.agents[aid]
                    if aid in self.command_queues:
                        del self.command_queues[aid]
                    logger.debug(f"Removed stale agent {aid}")
            except Exception:
                logger.debug("Periodic cleanup error", exc_info=True)

    async def _push_agents_snapshot(self):
        """Push one agent snapshot without blocking command processing."""
        try:
            dashboard_agents = {
                agent_id: {
                    key: value for key, value in agent.items()
                    if key not in {"session_key", "hmac_key", "_crypto"}
                }
                for agent_id, agent in self.agents.items()
            }
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{self.dashboard_url}/internal/agent/bulk_update",
                    json={"agents": dashboard_agents},
                    headers=self._dashboard_headers(),
                    timeout=aiohttp.ClientTimeout(total=5),
                ) as response:
                    if response.status >= 400:
                        logger.warning("Dashboard rejected initial agent sync: HTTP %s", response.status)
                    await response.read()
        except Exception:
            logger.debug("Could not push agent snapshot to dashboard", exc_info=True)

    def send_command(self, agent_id: int, action: str, payload: Dict) -> str:
        """Queue a command for an agent."""
        if agent_id not in self.command_queues:
            raise ValueError(f"Agent {agent_id} not connected")
        cmd_id = os.urandom(16).hex()
        command = {
            "type": "command",
            "cmd_id": cmd_id,
            "action": action,
            "payload": payload,
            "timestamp": time.time(),
        }
        self.command_queues[agent_id].put_nowait(command)

        # Audit: fire-and-forget, but don't let exceptions go unhandled
        task = asyncio.create_task(audit(
            action="command_sent",
            operator="system",
            agent_id=agent_id,
            details={"cmd_id": cmd_id, "action": action, "payload": payload},
        ))
        task.add_done_callback(lambda t: t.exception() and logger.warning(f"Audit task failed: {t.exception()}"))

        return cmd_id

    async def shutdown(self):
        await audit(
            action="server_shutdown",
            operator="system",
            details={"uptime": time.time()},
        )
        self._running = False
        if self._dashboard_task:
            self._dashboard_task.cancel()
            try:
                await self._dashboard_task
            except asyncio.CancelledError:
                pass
        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        logger.info("C2 Server stopped")


def main():
    parser = argparse.ArgumentParser(description="C2 Async Server")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=4444)
    parser.add_argument("--cert-file", default="certs/server.pem")
    parser.add_argument("--key-file", default="certs/server.key")
    parser.add_argument("--ca-file", default="certs/ca.pem")
    parser.add_argument("--password", help="Private key password")
    parser.add_argument("--per-agent-rate", type=float, default=10.0, help="Per-agent rate limit (req/s)")
    parser.add_argument("--per-agent-burst", type=int, default=20, help="Per-agent burst capacity")
    parser.add_argument("--global-rate", type=float, default=100.0, help="Global rate limit (req/s)")
    parser.add_argument("--global-burst", type=int, default=200, help="Global burst capacity")
    args = parser.parse_args()

    password = args.password.encode() if args.password else None

    server = C2Server(
        host=args.host, port=args.port,
        cert_file=args.cert_file, key_file=args.key_file,
        ca_file=args.ca_file, password=password,
        per_agent_rate=args.per_agent_rate,
        per_agent_burst=args.per_agent_burst,
        global_rate=args.global_rate,
        global_burst=args.global_burst,
    )

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def signal_handler():
        logger.info("Shutdown signal received")
        loop.create_task(server.shutdown())

    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, signal_handler)

    try:
        loop.run_until_complete(server.start())
    except KeyboardInterrupt:
        pass
    finally:
        loop.close()


if __name__ == "__main__":
    main()
