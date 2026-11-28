"""ModuleContext base para módulos do agente."""
import asyncio
import resource
import os
import sys
import importlib
from pathlib import Path
from typing import Any, Dict, Optional, Callable, Awaitable
from dataclasses import dataclass
import logging

logger = logging.getLogger("agent.modules")


@dataclass
class ResourceLimits:
    cpu_sec: int = 30
    mem_mb: int = 500
    fds: int = 256

    def enforce(self):
        """Aplica limites no processo atual (Linux)."""
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (self.cpu_sec, self.cpu_sec))
            mem_bytes = self.mem_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            resource.setrlimit(resource.RLIMIT_NOFILE, (self.fds, self.fds))
        except Exception as e:
            logger.warning(f"Failed to set resource limits: {e}")


class ModuleContext:
    """Contexto de execução passado para todo módulo."""

    def __init__(
        self,
        agent_id: int,
        config: Any,
        crypto: Any,
        transport_send: Callable[[bytes], Awaitable[None]],
        transport_recv: Callable[[], Awaitable[bytes]],
        audit_cb: Callable[[str, dict], Awaitable[None]],
        approval_cb: Callable[[str, str], Awaitable[bool]],
        rollback_cb: Callable[[], Awaitable[None]],
        stage_path: Path,
        limits: Optional[ResourceLimits] = None,
    ):
        self.agent_id = agent_id
        self.config = config
        self.crypto = crypto
        self._send = transport_send
        self._recv = transport_recv
        self.audit = audit_cb
        self.approval = approval_cb
        self.rollback = rollback_cb
        self.stage_path = stage_path
        self.limits = limits or ResourceLimits()
        self._module_cache: Dict[str, Any] = {}

    async def run_with_limits(self, coro, cpu_sec: int = None, mem_mb: int = None, fds: int = None):
        """Executa corrotina com limites de recursos + timeout + rollback automático."""
        limits = ResourceLimits(
            cpu_sec=cpu_sec or self.limits.cpu_sec,
            mem_mb=mem_mb or self.limits.mem_mb,
            fds=fds or self.limits.fds,
        )
        limits.enforce()
        try:
            return await asyncio.wait_for(coro, timeout=limits.cpu_sec + 5)
        except Exception as e:
            await self.rollback()
            raise

    async def run_module(self, name: str, args: dict) -> dict:
        """Importa e executa outro módulo (ex.: await ctx.run_module('creds', {'all': True}))."""
        if name not in self._module_cache:
            try:
                mod = importlib.import_module(f"agent.modules.linux.{name}")
                self._module_cache[name] = mod
            except ImportError as e:
                return {"error": f"Module {name} not found: {e}"}
        mod = self._module_cache[name]
        return await mod.run(self, args)

    async def send_envelope(self, msg: dict):
        """Envia envelope criptografado via transporte do agente."""
        from agent.core.crypto import AgentCrypto
        crypto = self.crypto
        seq = getattr(self, "_seq", 0) + 1
        self._seq = seq
        plaintext = __import__("json").dumps(msg, separators=(",", ":")).encode()
        nonce, ciphertext, tag = crypto.encrypt(plaintext)
        hmac_sig = crypto.sign(plaintext, seq)
        envelope = {
            "v": 2, "aid": self.agent_id, "ts": __import__("time").time(),
            "seq": seq, "nonce": nonce.hex(), "ct": ciphertext.hex(),
            "tag": tag.hex(), "hmac": hmac_sig,
        }
        await self._send(__import__("json").dumps(envelope, separators=(",", ":")).encode() + b"\n")


def get_module_context(agent) -> ModuleContext:
    """Factory: cria ModuleContext a partir do agente (C2Agent)."""
    return ModuleContext(
        agent_id=agent.agent_id,
        config=agent.config,
        crypto=agent.crypto,
        transport_send=agent._send,
        transport_recv=agent._recv,
        audit_cb=lambda action, details: None,  # agente não tem audit local
        approval_cb=lambda action, risk: True,  # sem approval no agente
        rollback_cb=lambda: None,
        stage_path=Path(agent.config.stager.linux.get("stage_path", "/tmp/.c2_stage")) / str(agent.agent_id),
    )