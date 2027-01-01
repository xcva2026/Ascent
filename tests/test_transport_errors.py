"""The transport error boundary: one exception type, two decisions.

An attempt either produces a snapshot or raises TransportError. The retry loop is
the only place that reads retryable - that split is what keeps "why did this fail"
from being re-derived at every call site, and it is what roadmap item B2 asked for:
the taxonomy has to be load-bearing, not decorative.
"""

from __future__ import annotations

import http.client

import httpx
import pytest

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.errors import LowhuntError, TransportError
from lowhunt.transport import Transport


def make_config(**kw) -> ScanConfig:
    base = dict(targets=["https://example.com"], rate=0, concurrency=2, retries=0)
    base.update(kw)
    return ScanConfig(**base)


def make_transport(config, handler) -> Transport:
    transport = Transport(config, "example.com")
    transport._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return transport


def attempt(transport: Transport, url: str = "https://example.com/"):
    async def go():
        return await transport._attempt_once(
            transport._client, "GET", url,
            merged={}, data=None, timeout=None, tags=(), history=(),
        )

    return go()


def test_connect_error_is_typed_and_not_retryable():
    def handler(request):
        raise httpx.ConnectError("connection refused")

    transport = make_transport(make_config(), handler)
    with pytest.raises(TransportError) as caught:
        run(attempt(transport))
    error = caught.value
    assert error.retryable is False
    assert error.method == "GET"
    assert error.url == "https://example.com/"
    assert "ConnectError" in error.reason
    assert isinstance(error, LowhuntError)


def test_timeout_is_retryable():
    def handler(request):
        raise httpx.ReadTimeout("too slow")

    transport = make_transport(make_config(), handler)
    with pytest.raises(TransportError) as caught:
        run(attempt(transport))
    assert caught.value.retryable is True
    assert "ReadTimeout" in caught.value.reason


def test_retry_budget_is_spent_then_an_error_snapshot_is_returned():
    calls: list[int] = []

    def handler(request):
        calls.append(1)
        raise httpx.ReadTimeout("too slow")

    transport = make_transport(make_config(retries=2, retry_backoff=0), handler)

    async def go():
        snap = await transport.request("GET", "https://example.com/x", cache=False)
        await transport.aclose()
        return snap

    snap = run(go())
    assert snap.status == 0
    assert "ReadTimeout" in snap.error
    assert len(calls) == 3
    assert transport.stats.failures == 3
    assert transport.stats.retries == 2


def test_public_request_never_raises_for_a_dead_host():
    """Checks call get()/post(); they must see a snapshot, not an exception."""

    def handler(request):
        raise httpx.ConnectError("nope")

    transport = make_transport(make_config(), handler)

    async def go():
        snap = await transport.get("https://example.com/", cache=False)
        await transport.aclose()
        return snap

    snap = run(go())
    assert snap is not None
    assert snap.status == 0
    assert snap.error


def test_raw_attempt_wraps_oserror(monkeypatch):
    class Broken:
        def __init__(self, *args, **kwargs):
            pass

        def putrequest(self, *args, **kwargs):
            raise OSError("socket gone")

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPConnection", Broken)
    transport = make_transport(make_config(), lambda request: httpx.Response(200))

    async def go():
        return await transport._raw_attempt(
            "GET", "http://127.0.0.1:1/jump?to=data:text/html,x", {},
            None, (), (),
        )

    with pytest.raises(TransportError) as caught:
        run(go())
    assert caught.value.retryable is False
    assert "OSError" in caught.value.reason
