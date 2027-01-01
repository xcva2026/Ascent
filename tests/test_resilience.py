"""What happens when the target is simply not there.

A typo in a URL used to cost a full connect timeout per attempt, per URL, per
crawl wave - minutes of silence that looks like a hang. A refused connection is
not transient, so it is not retried, and after three of them the transport stops
opening sockets and the engine says why.
"""

from __future__ import annotations

import httpx

from conftest import run
from lowhunt.config import ScanConfig
from lowhunt.transport import Transport


def _transport(handler, **kw) -> Transport:
    base = dict(targets=["http://127.0.0.1:9"], rate=0, concurrency=2, retries=2, timeout=2)
    base.update(kw)
    config = ScanConfig(**base)
    transport = Transport(config, "127.0.0.1")
    transport._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return transport


def _refusing(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("connection refused", request=request)


def test_connect_error_is_not_retried():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return _refusing(request)

    async def go():
        transport = _transport(handler, retries=2)
        snap = await transport.get("http://127.0.0.1:9/x")
        stats = transport.stats
        await transport.aclose()
        return snap, stats

    snap, stats = run(go())
    assert snap is not None and snap.error
    assert len(calls) == 1, "a refused connection must be attempted once"
    assert stats.failures == 1
    assert stats.retries == 0


def test_timeout_is_still_retried():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        raise httpx.ReadTimeout("slow", request=request)

    async def go():
        transport = _transport(handler, retries=2, retry_backoff=0.0)
        snap = await transport.get("http://127.0.0.1:9/y")
        stats = transport.stats
        await transport.aclose()
        return snap, stats

    snap, stats = run(go())
    assert snap is not None and snap.error
    assert len(calls) == 3, "a timeout is transient and worth retrying"
    assert stats.retries == 2


def test_unreachable_host_stops_sending_requests():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return _refusing(request)

    async def go():
        transport = _transport(handler, retries=0)
        for index in range(6):
            await transport.get(f"http://127.0.0.1:9/p{index}")
        unreachable = transport.unreachable
        budget = transport.budget_left
        await transport.aclose()
        return unreachable, budget, transport

    unreachable, budget, transport = run(go())
    assert unreachable is True
    # three probes tripped the breaker; the last three never opened a socket
    assert len(calls) == 3
    assert budget == transport.config.max_requests - 3


def test_one_success_clears_the_breaker():
    state = {"fail": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if state["fail"]:
            return _refusing(request)
        return httpx.Response(200, content=b"ok")

    async def go():
        transport = _transport(handler, retries=0)
        await transport.get("http://127.0.0.1:9/a")
        state["fail"] = False
        await transport.get("http://127.0.0.1:9/b")
        cleared = not transport.unreachable
        await transport.aclose()
        return cleared

    assert run(go()) is True
def test_security_txt_is_silent_when_the_request_failed():
    """A failed request is not evidence of absence."""
    from conftest import FakeTransport, run as run_coro
    from lowhunt.checks.base import CheckContext
    from lowhunt.checks.info import SecurityTxtCheck
    from lowhunt.config import ScanConfig
    from lowhunt.models import Target
    from lowhunt.scope import Scope

    target = Target.parse("https://example.com")
    transport = FakeTransport(lambda url, kw: None)     # every request returns None
    ctx = CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        transport,  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )
    assert run_coro(SecurityTxtCheck().run(ctx, target)) == []
