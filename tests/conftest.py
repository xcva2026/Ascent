"""Shared fixtures: synthetic snapshots, and a no-plugin async runner.

The async runner exists because the suite must pass on a bare interpreter
(``pytest`` alone, no ``pytest-asyncio``). Every async test is a plain ``def``
that calls :func:`run` on a coroutine, which also makes failures readable as
normal tracebacks instead of event-loop noise.
"""

from __future__ import annotations

import asyncio
import contextvars
import inspect
from typing import Any, Awaitable, Callable, TypeVar

import pytest

from lowhunt.config import ScanConfig
from lowhunt.models import Form, Observation, ScanStats, Target
from lowhunt.transport import Headers, RequestRecord, Snapshot

T = TypeVar("T")

#: per-check attribution bucket for the double (the engine sets one per run)
_FAKE_ATTRIB: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "fake_attribution", default=None
)


def run(coro: Awaitable[T]) -> T:
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# --------------------------------------------------------------------------- #
# Snapshot factory
# --------------------------------------------------------------------------- #


def make_snapshot(
    url: str = "https://example.com/",
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: str | bytes = "",
    *,
    set_cookies: tuple[str, ...] = (),
    elapsed_ms: float = 12.0,
) -> Snapshot:
    raw = body.encode("utf-8") if isinstance(body, str) else body
    pairs: list[tuple[str, str]] = list((headers or {}).items())
    pairs.extend(("set-cookie", cookie) for cookie in set_cookies)
    request = RequestRecord(
        method="GET",
        url=url,
        headers={"User-Agent": "lowhunt-test", "Accept": "*/*"},
    )
    return Snapshot(
        request=request,
        status=status,
        headers=Headers(pairs),
        body=raw,
        elapsed_ms=elapsed_ms,
    )


def make_observation(
    url: str = "https://example.com/",
    *,
    body: str = "",
    headers: dict[str, str] | None = None,
    status: int = 200,
    set_cookies: tuple[str, ...] = (),
    forms: tuple[Form, ...] = (),
    comments: tuple[str, ...] = (),
    inline_js: tuple[str, ...] = (),
    links: tuple[str, ...] = (),
) -> Observation:
    snap = make_snapshot(
        url=url,
        status=status,
        headers=headers or {"content-type": "text/html; charset=utf-8"},
        body=body,
        set_cookies=set_cookies,
    )
    return Observation(
        url=url,
        snapshot=snap,
        forms=forms,
        comments=comments,
        inline_js=inline_js,
        links=links,
    )


# --------------------------------------------------------------------------- #
# Duck-typed transport for checks that need I/O
# --------------------------------------------------------------------------- #


class FakeTransport:
    """Routes ``get`` through a callable, so a check's probes are scripted."""

    def __init__(
        self,
        handler: Callable[..., Snapshot | None],
        *,
        budget: int = 1000,
    ) -> None:
        self.handler = handler
        self._budget = budget
        self.calls: list[tuple[str, dict[str, Any]]] = []
        #: the engine reads transport.stats.requests to attribute per-check cost
        self.stats = ScanStats()
        # Handlers come in two shapes in this suite: handler(url) for the simple
        # cases and handler(url, kwargs) when the method or headers matter.
        # Detect once here instead of forcing every test to care.
        try:
            self._arity = len(inspect.signature(handler).parameters)
        except (TypeError, ValueError):
            self._arity = 2

    def _call(self, url: str, kwargs: dict[str, Any]) -> Snapshot | None:
        if self._arity <= 1:
            return self.handler(url)
        return self.handler(url, kwargs)

    @property
    def budget_left(self) -> int:
        return self._budget

    def burst(self, width: int):
        """The real transport reserves in-flight slots; the double has no slots to
        reserve, so it yields a no-op context and the check runs normally."""
        import contextlib

        @contextlib.asynccontextmanager
        async def _noop():
            yield max(1, int(width))

        return _noop()

    # -- attribution (mirrors Transport) ----------------------------------- #
    # The engine charges each check for its own sends through this pair, so the
    # double has to implement it; otherwise every engine test would AttributeError.

    def begin_attribution(self) -> tuple[list[int], object]:
        bucket: list[int] = [0]
        return bucket, _FAKE_ATTRIB.set(bucket)

    def end_attribution(self, token: object) -> None:
        _FAKE_ATTRIB.reset(token)  # type: ignore[arg-type]

    def _count(self) -> None:
        self.stats.requests += 1
        bucket = _FAKE_ATTRIB.get()
        if bucket is not None:
            bucket[0] += 1

    async def get(self, url: str, **kwargs: Any) -> Snapshot | None:
        self.calls.append((url, kwargs))
        self._budget -= 1
        self._count()
        return self._call(url, kwargs)

    async def head(self, url: str, **kwargs: Any) -> Snapshot | None:
        return await self.get(url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Snapshot | None:
        # The double has to satisfy TransportProtocol in full: a missing verb
        # here means a check that uses it can never be unit-tested.
        return await self.request("POST", url, **kwargs)

    async def request(self, method: str, url: str, **kwargs: Any) -> Snapshot | None:
        call_kwargs = {"method": method, **kwargs}
        self.calls.append((url, call_kwargs))
        self._budget -= 1
        self._count()
        return self._call(url, call_kwargs)


@pytest.fixture
def target() -> Target:
    return Target.parse("https://example.com")


@pytest.fixture
def config() -> ScanConfig:
    return ScanConfig(targets=["https://example.com"], rate=0, concurrency=2)
