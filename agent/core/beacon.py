"""
Beacon management for C2 agent.
Handles jitter, exponential backoff, fallback endpoints, and heartbeat scheduling.
"""
import asyncio
import logging
import random
import time
from dataclasses import dataclass, field
from typing import List, Optional, Callable, Awaitable

logger = logging.getLogger("c2-agent-beacon")


@dataclass
class Endpoint:
    host: str
    port: int
    transport: str = "tls"  # tls, websocket, http
    priority: int = 0
    last_success: float = 0.0
    failure_count: int = 0

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def mark_success(self):
        self.last_success = time.time()
        self.failure_count = 0

    def mark_failure(self):
        self.failure_count += 1


class JitterStrategy:
    """Jitter strategies for beacon intervals."""

    @staticmethod
    def full_jitter(base: int, jitter_percent: int) -> int:
        """Full jitter: random between 0 and base*(1+jitter)."""
        max_wait = int(base * (1 + jitter_percent / 100))
        return random.randint(0, max_wait)

    @staticmethod
    def equal_jitter(base: int, jitter_percent: int) -> int:
        """Equal jitter: base/2 + random(0, base/2 * jitter)."""
        half = base // 2
        jitter_range = int(half * jitter_percent / 100)
        return half + random.randint(0, jitter_range)

    @staticmethod
    def decorated_jitter(base: int, jitter_percent: int) -> int:
        """Decorated jitter: base + random(-jitter%, +jitter%)."""
        jitter_range = int(base * jitter_percent / 100)
        return base + random.randint(-jitter_range, jitter_range)


class FallbackEndpoints:
    """Manages a list of C2 endpoints with automatic failover."""

    def __init__(self, endpoints: List[Endpoint]):
        self.endpoints = sorted(endpoints, key=lambda e: e.priority)
        self._current_index = 0

    def current(self) -> Optional[Endpoint]:
        if not self.endpoints:
            return None
        return self.endpoints[self._current_index % len(self.endpoints)]

    def mark_current_success(self):
        ep = self.current()
        if ep:
            ep.mark_success()

    def mark_current_failure(self):
        ep = self.current()
        if ep:
            ep.mark_failure()
            # Move to next endpoint if this one is failing too much
            if ep.failure_count >= 3:
                self._current_index += 1
                logger.warning(f"Failing over from {ep.address} to next endpoint")

    def next(self) -> Optional[Endpoint]:
        self._current_index += 1
        return self.current()

    def reset(self):
        self._current_index = 0
        for ep in self.endpoints:
            ep.failure_count = 0


class BeaconManager:
    """Manages beacon loop with jitter and reconnection logic."""

    def __init__(self, agent_id: int, endpoints: FallbackEndpoints,
                 heartbeat_interval: int = 30, jitter_percent: int = 20,
                 max_backoff: int = 300, jitter_strategy: str = "decorated"):
        self.agent_id = agent_id
        self.endpoints = endpoints
        self.heartbeat_interval = heartbeat_interval
        self.jitter_percent = jitter_percent
        self.max_backoff = max_backoff
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self._on_beacon: Optional[Callable[[], Awaitable[None]]] = None
        self._on_reconnect: Optional[Callable[[], Awaitable[bool]]] = None
        self._backoff = 5

        if jitter_strategy == "full":
            self._jitter = JitterStrategy.full_jitter
        elif jitter_strategy == "equal":
            self._jitter = JitterStrategy.equal_jitter
        else:
            self._jitter = JitterStrategy.decorated_jitter

    def set_on_beacon(self, callback: Callable[[], Awaitable[None]]):
        self._on_beacon = callback

    def set_on_reconnect(self, callback: Callable[[], Awaitable[bool]]):
        self._on_reconnect = callback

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
            try:
                if self._on_beacon:
                    await self._on_beacon()
                self.endpoints.mark_current_success()
                self._backoff = 5  # reset backoff on success
            except Exception as e:
                logger.error(f"Beacon failed: {e}")
                self.endpoints.mark_current_failure()
                if self._on_reconnect:
                    success = await self._on_reconnect()
                    if not success:
                        await asyncio.sleep(self._backoff)
                        self._backoff = min(self._backoff * 2, self.max_backoff)
                        continue

            wait = self._jitter(self.heartbeat_interval, self.jitter_percent)
            await asyncio.sleep(wait)
