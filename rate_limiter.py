"""Token bucket rate limiter for per-agent and global limits."""
import asyncio
import time
from dataclasses import dataclass, field
from typing import Dict, Optional


@dataclass
class TokenBucket:
    """Token bucket for rate limiting."""
    rate: float  # tokens per second
    capacity: int  # max tokens
    tokens: float = field(init=False)
    last_update: float = field(init=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False)

    def __post_init__(self):
        self.tokens = self.capacity
        self.last_update = time.monotonic()

    async def take(self, tokens: int = 1) -> bool:
        """Try to take tokens. Returns True if successful, False if rate limited."""
        async with self._lock:
            now = time.monotonic()
            # Refill tokens based on elapsed time
            elapsed = now - self.last_update
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_update = now

            if self.tokens >= tokens:
                self.tokens -= tokens
                return True
            return False

    async def wait_for(self, tokens: int = 1) -> None:
        """Block until tokens are available."""
        while not await self.take(tokens):
            await asyncio.sleep(0.1)


class RateLimiter:
    """Per-agent and global rate limiter using token buckets."""

    def __init__(
        self,
        per_agent_rate: float = 10.0,
        per_agent_burst: int = 20,
        global_rate: float = 100.0,
        global_burst: int = 200,
    ):
        self.per_agent_rate = per_agent_rate
        self.per_agent_burst = per_agent_burst
        self.global_rate = global_rate
        self.global_burst = global_burst
        self._agent_buckets: Dict[int, TokenBucket] = {}
        self._global_bucket = TokenBucket(global_rate, global_burst)
        self._lock = asyncio.Lock()

    async def _get_agent_bucket(self, agent_id: int) -> TokenBucket:
        """Get or create token bucket for agent (thread-safe)."""
        if agent_id not in self._agent_buckets:
            self._agent_buckets[agent_id] = TokenBucket(
                self.per_agent_rate, self.per_agent_burst
            )
        return self._agent_buckets[agent_id]

    async def check(self, agent_id: int) -> bool:
        """Check if request is allowed (non-blocking)."""
        async with self._lock:
            agent_bucket = await self._get_agent_bucket(agent_id)
            agent_ok = await agent_bucket.take()
            global_ok = await self._global_bucket.take()
            return agent_ok and global_ok

    async def wait(self, agent_id: int) -> None:
        """Wait until request is allowed."""
        async with self._lock:
            agent_bucket = await self._get_agent_bucket(agent_id)
        await agent_bucket.wait_for()
        await self._global_bucket.wait_for()

    async def cleanup_stale(self, max_age: float = 3600.0) -> int:
        """Remove buckets not used in max_age seconds. Returns count removed."""
        async with self._lock:
            now = time.monotonic()
            removed = 0
            stale_agents = [
                aid for aid, bucket in self._agent_buckets.items()
                if now - bucket.last_update > max_age
            ]
            for aid in stale_agents:
                del self._agent_buckets[aid]
                removed += 1
            return removed