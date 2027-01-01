"""Browsers are the heaviest thing a scan can start; cap them process-wide."""

from __future__ import annotations

import asyncio

from lowhunt.render import Renderer, _limiter


def test_same_limit_shares_one_semaphore():
    assert _limiter(2) is _limiter(2)
    assert _limiter(3) is not _limiter(2)


def test_renders_are_serialised_at_limit_one():
    peak = 0
    live = 0

    class _Counting(Renderer):
        async def _render(self, url: str) -> str | None:
            nonlocal peak, live
            live += 1
            peak = max(peak, live)
            await asyncio.sleep(0.05)
            live -= 1
            return ""

    async def run_two():
        first = _Counting(budget=5, limit=99)
        second = _Counting(budget=5, limit=99)
        # force the shared limiter to size 1 for this test
        first.limit = second.limit = 1
        await asyncio.gather(first.dom("http://a.test/"), second.dom("http://b.test/"))

    asyncio.run(run_two())
    assert peak == 1, "two renders ran at once despite a limit of one"


def test_default_limit_is_two():
    assert Renderer().limit == 2
