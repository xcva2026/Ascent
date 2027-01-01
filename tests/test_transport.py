"""Transport internals: header abstraction, rate control, cache bounds, coalescing.

These tests drive a real ``httpx.AsyncClient`` wired to ``httpx.MockTransport``,
so the code path under test is the production one - streaming, decoding,
snapshot construction - without a socket.
"""

from __future__ import annotations

import asyncio

import httpx


from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.transport import EMPTY_HEADERS, Headers, TokenBucket, Transport


# --------------------------------------------------------------------------- #
# Per-check attribution (E1)
# --------------------------------------------------------------------------- #


def test_attribution_counts_only_this_tasks_sends():
    """Two concurrent callers must not be charged for each other's requests.

    Subtracting the global counter (the old way) did exactly that: whichever
    check finished later was billed for everything its neighbours sent while it
    was awaiting. Here both workers interleave on one transport.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"body")

    transport = make_transport(make_config(), handler)

    async def worker(n: int) -> int:
        counter, token = transport.begin_attribution()
        try:
            for i in range(n):
                await transport.request("GET", f"https://example.com/w{n}-{i}", cache=False)
        finally:
            transport.end_attribution(token)
        return counter[0]

    async def both():
        return await asyncio.gather(worker(3), worker(5))

    assert run(both()) == [3, 5]
    assert transport.stats.requests == 8


def test_attribution_does_not_count_a_cache_hit():
    """A served-from-cache response is not a request and must not be billed."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"same")

    transport = make_transport(make_config(), handler)

    async def go() -> int:
        counter, token = transport.begin_attribution()
        try:
            await transport.request("GET", "https://example.com/once")
            await transport.request("GET", "https://example.com/once")
        finally:
            transport.end_attribution(token)
        return counter[0]

    assert run(go()) == 1
    assert transport.stats.cached == 1


def test_attribution_outside_a_holder_counts_nothing():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x")

    transport = make_transport(make_config(), handler)
    run(transport.request("GET", "https://example.com/loose"))
    assert transport.stats.requests == 1     # the scan still counts it


# --------------------------------------------------------------------------- #
# Headers
# --------------------------------------------------------------------------- #


def test_headers_case_insensitive_lookup():
    headers = Headers([("Content-Type", "text/html"), ("X-Frame-Options", "DENY")])
    assert headers.get("content-type") == "text/html"
    assert headers.get("CONTENT-TYPE") == "text/html"
    assert headers.get("content-type", "fallback") == "text/html"
    assert headers.get("missing", "fallback") == "fallback"


def test_headers_preserve_repeated_values():
    headers = Headers([("set-cookie", "a=1"), ("set-cookie", "b=2"), ("set-cookie", "c=3")])
    assert headers.get_all("Set-Cookie") == ["a=1", "b=2", "c=3"]
    assert headers.get("set-cookie") == "a=1"       # first value, deterministic


def test_headers_missing_returns_empty_list_not_none():
    assert Headers().get_all("set-cookie") == []


def test_headers_membership_and_len():
    headers = Headers([("a", "1"), ("b", "2")])
    assert "A" in headers
    assert "z" not in headers
    assert len(headers) == 2
    assert list(headers.keys()) == ["a", "b"]


def test_headers_items_keeps_wire_order():
    headers = Headers([("z", "1"), ("a", "2"), ("m", "3")])
    assert [k for k, _ in headers.items()] == ["z", "a", "m"]


def test_empty_headers_singleton_is_falsey():
    assert not EMPTY_HEADERS
    assert len(EMPTY_HEADERS) == 0


def test_headers_from_httpx():
    source = httpx.Headers([("X-Test", "yes")])
    headers = Headers.from_httpx(source)
    assert headers.get("x-test") == "yes"


# --------------------------------------------------------------------------- #
# Token bucket
# --------------------------------------------------------------------------- #


def test_token_bucket_unlimited_rate_is_instant():
    async def go():
        bucket = TokenBucket(0)
        for _ in range(50):
            await bucket.acquire()
    run(go())


def test_token_bucket_penalty_halves_rate():
    bucket = TokenBucket(20)
    bucket.penalise()
    assert bucket.rate == 10
    bucket.penalise()
    assert bucket.rate == 5
    assert bucket.penalties == 2


def test_token_bucket_penalty_has_floor():
    bucket = TokenBucket(4)
    for _ in range(10):
        bucket.penalise()
    assert bucket.rate >= 0.5


def test_token_bucket_reward_recovers_but_never_exceeds_base():
    bucket = TokenBucket(20)
    bucket.penalise()               # 10
    for _ in range(200):
        bucket.reward()
    assert bucket.rate == 20        # capped at base, not above


def test_token_bucket_reward_is_noop_on_unlimited():
    bucket = TokenBucket(0)
    bucket.reward()
    assert bucket.rate == 0


# --------------------------------------------------------------------------- #
# Transport against a mock HTTP layer
# --------------------------------------------------------------------------- #


def make_config(**kw) -> ScanConfig:
    base = dict(targets=["https://example.com"], rate=0, concurrency=4, retries=0)
    base.update(kw)
    return ScanConfig(**base)


def make_transport(config: ScanConfig, handler) -> Transport:
    transport = Transport(config, "example.com")
    transport._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return transport


def test_request_returns_snapshot_with_headers():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, headers={"X-Probe": "ok"}, content=b"<html>hi</html>")

    async def go():
        transport = make_transport(make_config(), handler)
        snap = await transport.get("https://example.com/")
        await transport.aclose()
        return snap

    snap = run(go())
    assert snap is not None
    assert snap.status == 200
    assert snap.header("x-probe") == "ok"
    assert "hi" in snap.text()
    assert calls == ["https://example.com/"]


def test_get_is_cached_after_first_fetch():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, content=b"body")

    async def go():
        transport = make_transport(make_config(), handler)
        first = await transport.get("https://example.com/a")
        second = await transport.get("https://example.com/a")
        stats = transport.stats
        await transport.aclose()
        return first, second, stats

    first, second, stats = run(go())
    assert first is second
    assert len(calls) == 1
    assert stats.cached == 1


def test_concurrent_identical_gets_are_coalesced():
    """Five coroutines, one URL: exactly one upstream call, five identical results.

    The handler must actually suspend - a synchronous MockTransport resolves the
    whole request before the other coroutines ever run, which exercises the cache
    path instead of the singleflight path. Both end at "one upstream call", but
    only the suspending handler proves coalescing.
    """
    calls: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        await asyncio.sleep(0.02)
        return httpx.Response(200, content=b"shared")

    async def go():
        transport = make_transport(make_config(concurrency=8), handler)
        results = await asyncio.gather(
            *(transport.get("https://example.com/same") for _ in range(5))
        )
        stats = transport.stats
        await transport.aclose()
        return results, stats

    results, stats = run(go())
    assert len(calls) == 1, f"expected 1 upstream call, got {len(calls)}"
    assert len(results) == 5
    assert all(r is not None and r.text() == "shared" for r in results)
    assert stats.coalesced == 4, "followers must be counted as coalesced"
    assert stats.requests == 1


def test_synchronous_handler_falls_through_to_cache():
    """Same guarantee, different mechanism: no suspension means a cache hit."""
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, content=b"shared")

    async def go():
        transport = make_transport(make_config(concurrency=8), handler)
        await asyncio.gather(
            *(transport.get("https://example.com/same") for _ in range(5))
        )
        stats = transport.stats
        await transport.aclose()
        return stats

    stats = run(go())
    assert len(calls) == 1
    assert stats.cached == 4


def test_different_urls_are_not_coalesced():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, content=b"x")

    async def go():
        transport = make_transport(make_config(concurrency=4), handler)
        await asyncio.gather(
            transport.get("https://example.com/a"),
            transport.get("https://example.com/b"),
            transport.get("https://example.com/c"),
        )
        await transport.aclose()

    run(go())
    assert len(calls) == 3


def test_cache_respects_byte_budget():
    """A body larger than the whole cache budget is never stored."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 5000)

    async def go():
        config = make_config(cache_bytes=1024 * 1024)   # clamped to 1 MiB min
        transport = make_transport(config, handler)
        transport.config.cache_bytes = 2048             # force a tiny budget
        await transport.get("https://example.com/big")
        after = transport.cache_bytes
        cached = transport.stats.cached
        await transport.aclose()
        return after, cached

    after, cached = run(go())
    assert after == 0, "oversized body must not be cached"
    assert cached == 0


def test_cache_evicts_lru_when_budget_exceeded():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"y" * 400)

    async def go():
        transport = make_transport(make_config(), handler)
        transport.config.cache_bytes = 1000
        for i in range(5):
            await transport.get(f"https://example.com/p{i}")
        entries = len(transport._cache)
        used = transport.cache_bytes
        await transport.aclose()
        return entries, used

    entries, used = run(go())
    assert entries >= 1
    assert used <= 1000


def test_body_truncation_marks_snapshot():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"z" * 5000)

    async def go():
        transport = make_transport(make_config(max_body_bytes=1024), handler)
        snap = await transport.get("https://example.com/big")
        await transport.aclose()
        return snap

    snap = run(go())
    assert snap is not None
    assert len(snap.body) == 1024
    assert snap.truncated is True


def test_error_returns_snapshot_with_error_not_exception():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    async def go():
        transport = make_transport(make_config(), handler)
        snap = await transport.get("https://example.com/down")
        await transport.aclose()
        return snap

    snap = run(go())
    assert snap is not None
    assert snap.error is not None
    assert snap.status == 0


def test_budget_exhaustion_returns_none():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x")

    async def go():
        transport = make_transport(make_config(max_requests=10), handler)
        got = None
        for i in range(15):
            got = await transport.get(f"https://example.com/{i}")
        left = transport.budget_left
        await transport.aclose()
        return got, left

    got, left = run(go())
    assert left <= 0
    assert got is None


def test_follow_records_redirect_history():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/start":
            return httpx.Response(302, headers={"Location": "/end"})
        return httpx.Response(200, content=b"arrived")

    async def go():
        transport = make_transport(make_config(), handler)
        snap = await transport.get("https://example.com/start", follow=True)
        await transport.aclose()
        return snap

    snap = run(go())
    assert snap is not None
    assert snap.status == 200
    assert "arrived" in snap.text()
    assert snap.history == ("https://example.com/start",)


def test_post_is_never_cached_or_coalesced():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.method)
        return httpx.Response(200, content=b"ok")

    async def go():
        transport = make_transport(make_config(), handler)
        await transport.post("https://example.com/form", data="a=1")
        await transport.post("https://example.com/form", data="a=1")
        await transport.aclose()

    run(go())
    assert calls == ["POST", "POST"]


def test_followed_response_is_not_cached_under_the_original_url():
    """A 302 followed to a 200 must not make a later no-follow probe return 200.

    The cache key is the requested URL; a followed response belongs to the final
    one. Sharing the key meant an open-redirect check that asked again without
    following got the destination page and concluded there was no redirect.
    """
    def handler(request):
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "/b"}, content=b"")
        return httpx.Response(200, content=b"<html>final</html>")

    transport = make_transport(make_config(), handler)

    async def go():
        followed = await transport.request("GET", "https://example.com/a", follow=True)
        plain = await transport.request("GET", "https://example.com/a", follow=False)
        return followed, plain

    followed, plain = run(go())
    assert followed is not None and followed.status == 200
    assert followed.history == ("https://example.com/a",)
    assert plain is not None and plain.status == 302, "the redirect was cached away"