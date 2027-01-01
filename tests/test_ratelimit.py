"""The bucket decides how fast we hit somebody else's server; test the edges."""

from __future__ import annotations

import asyncio
import time

import pytest

from lowhunt.ratelimit import TokenBucket


def test_a_zero_rate_disables_throttling() -> None:
    bucket = TokenBucket(rate=0, burst=1)

    async def run() -> float:
        started = time.monotonic()
        for _ in range(50):
            await bucket.acquire()
        return time.monotonic() - started

    assert asyncio.run(run()) < 0.2


def test_the_burst_is_available_immediately() -> None:
    bucket = TokenBucket(rate=1, burst=5)

    async def run() -> float:
        started = time.monotonic()
        for _ in range(5):
            await bucket.acquire()
        return time.monotonic() - started

    assert asyncio.run(run()) < 0.1


def test_an_exhausted_bucket_makes_the_next_request_wait() -> None:
    bucket = TokenBucket(rate=50, burst=1)

    async def run() -> float:
        await bucket.acquire()            # takes the only token
        started = time.monotonic()
        await bucket.acquire()            # must wait ~1/50s
        return time.monotonic() - started

    assert asyncio.run(run()) >= 0.01


def test_backpressure_halves_the_rate_but_never_below_the_floor() -> None:
    bucket = TokenBucket(rate=8, burst=2)
    bucket.penalise()
    assert bucket.rate == pytest.approx(4.0)
    for _ in range(10):
        bucket.penalise()
    assert bucket.rate == pytest.approx(0.5)      # floor
    assert bucket.penalties == 11


def test_recovery_is_gradual_and_capped_at_the_configured_rate() -> None:
    bucket = TokenBucket(rate=10, burst=2)
    bucket.penalise()                              # 5.0
    bucket.reward()
    assert bucket.rate == pytest.approx(5.5)
    for _ in range(50):
        bucket.reward()
    assert bucket.rate == pytest.approx(10.0)      # never above base


def test_reward_does_nothing_when_throttling_is_disabled() -> None:
    bucket = TokenBucket(rate=0, burst=1)
    bucket.penalise()
    bucket.reward()
    assert bucket.rate == 0
