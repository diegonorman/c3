"""
Pivot Manager — SOCKS5 proxy, reverse port forwarding, tunnel chaining.
Supports multi-hop agent chaining (agent A → agent B → target).
Integrates with agent transport layer for encrypted tunnels.
"""
import asyncio
import base64
import hashlib
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from ._shared import run_cmd, ok, fail
except ImportError:
    from _shared import run_cmd, ok, fail


# ==================== DATA MODELS ====================

@dataclass
class PivotSession:
    """Active pivot session (SOCKS5 listener or reverse forward)."""
    id: str
    type: str                      # "socks5", "reverse_forward", "chain"
    bind_addr: str                 # Local bind address (e.g., "127.0.0.1:1080")
    target_addr: str               # Target address (e.g., "10.0.0.50:3389")
    agent_chain: List[int] = field(default_factory=list)  # [agent1_id, agent2_id, ...]
    status: str = "starting"       # starting, active, closing, closed
    created: float = field(default_factory=time.time)
    bytes_tx: int = 0
    bytes_rx: int = 0
    connections: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "bind_addr": self.bind_addr,
            "target_addr": self.target_addr,
            "agent_chain": self.agent_chain,
            "status": self.status,
            "created": self.created,
            "bytes_tx": self.bytes_tx,
            "bytes_rx": self.bytes_rx,
            "connections": self.connections,
            "metadata": self.metadata,
        }


@dataclass
class TunnelHop:
    """Single hop in a multi-hop chain."""
    agent_id: int
    next_hop_addr: str             # Next agent's address (or target)
    transport: Any = None          # Transport instance
    crypto: Any = None             # AgentCrypto instance
    established: bool = False


# ==================== SOCKS5 PROTOCOL ====================

class SOCKS5Protocol:
    """SOCKS5 server implementation (RFC 1928)."""

    # SOCKS5 constants
    VERSION = 5
    AUTH_NONE = 0x00
    AUTH_GSSAPI = 0x01
    AUTH_USERPASS = 0x02
    AUTH_UNACCEPTABLE = 0xFF

    CMD_CONNECT = 0x01
    CMD_BIND = 0x02
    CMD_UDP_ASSOCIATE = 0x03

    ATYP_IPV4 = 0x01
    ATYP_DOMAIN = 0x03
    ATYP_IPV6 = 0x04

    REP_SUCCEEDED = 0x00
    REP_GENERAL_FAILURE = 0x01
    REP_CONNECTION_NOT_ALLOWED = 0x02
    REP_NETWORK_UNREACHABLE = 0x03
    REP_HOST_UNREACHABLE = 0x04
    REP_CONNECTION_REFUSED = 0x05
    REP_TTL_EXPIRED = 0x06
    REP_COMMAND_NOT_SUPPORTED = 0x07
    REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

    @staticmethod
    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                            pivot_manager: "PivotManager", session_id: str) -> None:
        """Handle SOCKS5 client connection."""
        try:
            # 1. Greeting + auth negotiation
            greeting = await reader.readexactly(2)
            if greeting[0] != SOCKS5Protocol.VERSION:
                writer.close()
                return
            nmethods = greeting[1]
            methods = await reader.readexactly(nmethods)

            # We only support no-auth
            if SOCKS5Protocol.AUTH_NONE not in methods:
                writer.write(bytes([SOCKS5Protocol.VERSION, SOCKS5Protocol.AUTH_UNACCEPTABLE]))
                await writer.drain()
                writer.close()
                return

            writer.write(bytes([SOCKS5Protocol.VERSION, SOCKS5Protocol.AUTH_NONE]))
            await writer.drain()

            # 2. Request
            req = await reader.readexactly(4)
            if req[0] != SOCKS5Protocol.VERSION or req[1] != SOCKS5Protocol.CMD_CONNECT:
                await SOCKS5Protocol._send_reply(writer, SOCKS5Protocol.REP_COMMAND_NOT_SUPPORTED)
                return

            # Parse target address
            atyp = req[3]
            if atyp == SOCKS5Protocol.ATYP_IPV4:
                addr_bytes = await reader.readexactly(4)
                target_ip = socket.inet_ntoa(addr_bytes)
            elif atyp == SOCKS5Protocol.ATYP_DOMAIN:
                domain_len = (await reader.readexactly(1))[0]
                domain = (await reader.readexactly(domain_len)).decode()
                target_ip = domain  # Will resolve via agent
            elif atyp == SOCKS5Protocol.ATYP_IPV6:
                addr_bytes = await reader.readexactly(16)
                target_ip = socket.inet_ntop(socket.AF_INET6, addr_bytes)
            else:
                await SOCKS5Protocol._send_reply(writer, SOCKS5Protocol.REP_ADDRESS_TYPE_NOT_SUPPORTED)
                return

            port_bytes = await reader.readexactly(2)
            target_port = struct.unpack("!H", port_bytes)[0]

            # 3. Forward through pivot chain
            await pivot_manager.forward_socks5(session_id, target_ip, target_port, reader, writer)

        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            writer.close()

    @staticmethod
    async def _send_reply(writer: asyncio.StreamWriter, rep: int, addr: str = "0.0.0.0", port: int = 0):
        """Send SOCKS5 reply."""
        if isinstance(addr, str) and "." in addr:
            atyp = SOCKS5Protocol.ATYP_IPV4
            addr_bytes = socket.inet_aton(addr)
        else:
            atyp = SOCKS5Protocol.ATYP_IPV4
            addr_bytes = socket.inet_aton("0.0.0.0")
        port_bytes = struct.pack("!H", port)
        reply = bytes([SOCKS5Protocol.VERSION, rep, 0x00, atyp]) + addr_bytes + port_bytes
        writer.write(reply)
        await writer.drain()


# ==================== PIVOT MANAGER ====================

class PivotManager:
    """
    High-level pivot manager: SOCKS5, reverse forward, tunnel chaining.

    Usage:
        mgr = PivotManager(agent_id=1, agent_crypto=agent.crypto, transport_send=agent._send)

        # Start SOCKS5 listener
        session = await mgr.start_socks5("127.0.0.1:1080", target_agent_id=2)

        # Reverse forward (agent listens, we connect)
        session = await mgr.reverse_forward("0.0.0.0:8080", "10.0.0.50:80", via_agent=3)

        # Multi-hop chain
        session = await mgr.chain_through([1, 2, 4], "10.0.0.50:3389")

        # List sessions
        mgr.list_sessions()
    """

    def __init__(self, agent_id: int, agent_crypto: Any, transport_send: callable):
        self.agent_id = agent_id
        self.crypto = agent_crypto
        self._send = transport_send  # async function to send envelope
        self.sessions: Dict[str, PivotSession] = {}
        self._listeners: Dict[str, asyncio.Server] = {}
        self._socks5_servers: Dict[str, asyncio.Server] = {}

    # ----- SOCKS5 LISTENER -----

    async def start_socks5(self, bind_addr: str, target_agent_id: int = None) -> PivotSession:
        """Start SOCKS5 proxy listener on this agent."""
        session_id = hashlib.sha256(f"socks5:{bind_addr}:{time.time()}".encode()).hexdigest()[:16]
        session = PivotSession(
            id=session_id,
            type="socks5",
            bind_addr=bind_addr,
            target_addr=f"agent:{target_agent_id}" if target_agent_id else "local",
            agent_chain=[target_agent_id] if target_agent_id else [],
        )
        self.sessions[session_id] = session

        host, port = bind_addr.split(":")
        port = int(port)

        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            await SOCKS5Protocol.handle_client(reader, writer, self, session_id)

        server = await asyncio.start_server(handle_client, host, port)
        self._socks5_servers[session_id] = server
        session.status = "active"

        asyncio.create_task(self._serve_socks5(session_id, server))
        return session

    async def _serve_socks5(self, session_id: str, server: asyncio.Server):
        async with server:
            await server.serve_forever()

    # ----- REVERSE FORWARD -----

    async def reverse_forward(self, listen_addr: str, target_addr: str, via_agent: int = None) -> PivotSession:
        """Start reverse port forward: agent listens on listen_addr, forwards to target_addr via via_agent."""
        session_id = hashlib.sha256(f"revfwd:{listen_addr}->{target_addr}:{time.time()}".encode()).hexdigest()[:16]
        session = PivotSession(
            id=session_id,
            type="reverse_forward",
            bind_addr=listen_addr,
            target_addr=target_addr,
            agent_chain=[via_agent] if via_agent else [],
        )
        self.sessions[session_id] = session

        host, port = listen_addr.split(":")
        port = int(port)

        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            # Connect to target via agent chain
            if via_agent:
                await self._forward_via_agent(via_agent, target_addr, reader, writer)
            else:
                # Direct connect (for same-host forwards)
                try:
                    target_host, target_port = target_addr.split(":")
                    target_port = int(target_port)
                    target_reader, target_writer = await asyncio.open_connection(target_host, target_port)
                    await asyncio.gather(
                        self._pipe(reader, target_writer),
                        self._pipe(target_reader, writer),
                    )
                except Exception:
                    pass
                finally:
                    writer.close()

        server = await asyncio.start_server(handle_client, host, port)
        self._listeners[session_id] = server
        session.status = "active"
        asyncio.create_task(self._serve_listener(session_id, server))
        return session

    async def _serve_listener(self, session_id: str, server: asyncio.Server):
        async with server:
            await server.serve_forever()

    # ----- TUNNEL CHAINING (MULTI-HOP) -----

    async def chain_through(self, agent_chain: List[int], target_addr: str) -> PivotSession:
        """
        Create multi-hop tunnel: this agent -> agent_chain[0] -> agent_chain[1] -> ... -> target.
        """
        session_id = hashlib.sha256(f"chain:{':'.join(map(str, agent_chain))}:{target_addr}:{time.time()}".encode()).hexdigest()[:16]
        session = PivotSession(
            id=session_id,
            type="chain",
            bind_addr=f"local:{session_id[:8]}",
            target_addr=target_addr,
            agent_chain=agent_chain,
        )
        self.sessions[session_id] = session
        session.status = "active"

        # For each hop, we send a "tunnel_open" command to the next agent
        # The last agent in chain connects to target_addr
        # This is a simplified implementation - real version would use envelope protocol
        for i, next_agent_id in enumerate(agent_chain):
            # Send tunnel_open to next agent
            msg = {
                "type": "tunnel_open",
                "session_id": session_id,
                "hop_index": i,
                "total_hops": len(agent_chain),
                "target_addr": target_addr if i == len(agent_chain) - 1 else f"agent:{agent_chain[i+1]}",
            }
            await self._send_envelope(msg)

        return session

    async def _forward_via_agent(self, agent_id: int, target_addr: str,
                                  local_reader: asyncio.StreamReader, local_writer: asyncio.StreamWriter):
        """Forward traffic via another agent using envelope protocol."""
        # This would send data via encrypted envelopes to the target agent
        # The target agent would then connect to target_addr and relay
        pass  # Implementation depends on server-side tunnel handling

    async def _send_envelope(self, message: Dict[str, Any]) -> bool:
        """Send message via agent's encrypted transport."""
        if self.crypto and self._send:
            data = self.crypto.encode_envelope(message)
            return await self._send(data)
        return False

    # ----- PIPE HELPER -----

    async def _pipe(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Pipe data from reader to writer."""
        try:
            while True:
                data = await reader.read(4096)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    # ----- SESSION MANAGEMENT -----

    def list_sessions(self) -> List[Dict[str, Any]]:
        return [s.to_dict() for s in self.sessions.values()]

    def get_session(self, session_id: str) -> Optional[PivotSession]:
        return self.sessions.get(session_id)

    async def close_session(self, session_id: str) -> bool:
        session = self.sessions.get(session_id)
        if not session:
            return False

        session.status = "closing"

        # Close SOCKS5 server
        server = self._socks5_servers.pop(session_id, None)
        if server:
            server.close()
            await server.wait_closed()

        # Close generic listener
        listener = self._listeners.pop(session_id, None)
        if listener:
            listener.close()
            await listener.wait_closed()

        session.status = "closed"
        return True

    async def close_all(self):
        for session_id in list(self.sessions.keys()):
            await self.close_session(session_id)


# ==================== HIGH-LEVEL HELPER ====================

async def start_pivot(
    agent_id: int,
    agent_crypto: Any,
    transport_send: callable,
    action: str,
    **kwargs
) -> Dict[str, Any]:
    """One-liner pivot operations."""
    mgr = PivotManager(agent_id, agent_crypto, transport_send)

    if action == "socks5":
        session = await mgr.start_socks5(kwargs["bind_addr"], kwargs.get("target_agent_id"))
        return session.to_dict()
    elif action == "reverse_forward":
        session = await mgr.reverse_forward(kwargs["listen_addr"], kwargs["target_addr"], kwargs.get("via_agent"))
        return session.to_dict()
    elif action == "chain":
        session = await mgr.chain_through(kwargs["agent_chain"], kwargs["target_addr"])
        return session.to_dict()
    elif action == "list":
        return {"sessions": mgr.list_sessions()}
    elif action == "close":
        await mgr.close_session(kwargs["session_id"])
        return {"success": True}
    return {"success": False, "error": "Unknown action"}