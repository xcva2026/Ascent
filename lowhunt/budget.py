"""One budget for the whole batch (B5).

A scan of twenty sub-domains used to create twenty transports, each with its own
token bucket and its own request ceiling. The rate limit says 15 requests per
second, and the batch then sent 300 - a promise broken by construction.

The fix is a ledger owned by the batch: one bucket, one counter, shared by every
transport in it. Single-target scans pass no ledger and keep the old behaviour,
so nothing changes for the common case.
"""

from __future__ import annotations

import asyncio

from lowhunt.ratelimit import TokenBucket


class BudgetLedger:
    """A token bucket plus a request ceiling, shared across transports."""

    __slots__ = ("bucket", "_left", "_ceiling", "_lock")

    def __init__(self, rate: float, burst: int, max_requests: int) -> None:
        self.bucket = TokenBucket(rate, burst)
        self._ceiling = max(0, int(max_requests))
        self._left = self._ceiling
        self._lock: asyncio.Lock | None = None

    @classmethod
    def from_config(cls, config) -> "BudgetLedger":
        return cls(config.rate, config.burst, config.max_requests)

    def _guard(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    @property
    def left(self) -> int:
        return self._left

    @property
    def ceiling(self) -> int:
        return self._ceiling

    async def spend(self, n: int = 1) -> bool:
        """Reserve n requests; False means the ceiling is reached."""
        async with self._guard():
            if self._left < n:
                return False
            self._left -= n
            return True

    async def acquire_token(self) -> None:
        """Wait for rate-limit permission. Shared, so the batch is paced once."""
        await self.bucket.acquire()


__all__ = ["BudgetLedger"]