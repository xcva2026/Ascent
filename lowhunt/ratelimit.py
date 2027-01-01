"""Token bucket with backpressure penalty and slow recovery.

Why a self-tuning bucket instead of a fixed delay: the correct request rate is a
property of the *server*, not of our configuration. A target that answers 429 is
telling us the configured rate is wrong, and the polite response is to cut the
rate immediately and creep back only after a sustained clean run.
"""

from __future__ import annotations

import asyncio
import time

from lowhunt.utils import LOG


class TokenBucket:
    """``rate=0`` disables throttling entirely."""

    __slots__ = ("_base_rate", "_rate", "_capacity", "_tokens", "_updated",
                 "_lock", "_penalties")

    def __init__(self, rate: float, burst: int = 10) -> None:
        self._base_rate = max(0.0, float(rate))
        self._rate = self._base_rate
        self._capacity = max(1.0, float(burst))
        self._tokens = self._capacity
        self._updated = time.monotonic()
        self._lock: asyncio.Lock | None = None
        self._penalties = 0

    def _ensure_lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def acquire(self, weight: float = 1.0) -> None:
        if self._rate <= 0:
            return
        async with self._ensure_lock():
            while True:
                now = time.monotonic()
                self._tokens = min(
                    self._capacity, self._tokens + (now - self._updated) * self._rate
                )
                self._updated = now
                if self._tokens >= weight:
                    self._tokens -= weight
                    return
                deficit = weight - self._tokens
                await asyncio.sleep(deficit / self._rate)

    # -- adaptive ---------------------------------------------------------- #

    def penalise(self) -> None:
        """Called on 429/503. Halves the rate, never below 0.5 rps."""
        if self._rate <= 0:
            return
        self._rate = max(0.5, self._rate * 0.5)
        self._penalties += 1
        LOG.debug("rate limited; throttling to %.2f req/s", self._rate)

    def reward(self) -> None:
        """Called after a clean streak; recovers 10% of the gap to base rate."""
        if self._rate <= 0 or self._base_rate <= 0:
            return
        if self._rate >= self._base_rate:
            self._rate = self._base_rate
            return
        self._rate = min(self._base_rate, self._rate * 1.1)

    # -- introspection ----------------------------------------------------- #

    @property
    def rate(self) -> float:
        return self._rate

    @property
    def base_rate(self) -> float:
        return self._base_rate

    @property
    def penalties(self) -> int:
        return self._penalties


__all__ = ["TokenBucket"]
