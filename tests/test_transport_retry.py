"""The retry boundary decides how long a failure costs and what the report says.

These tests drive _send directly with a scripted _attempt_once, so no socket is opened
and each branch (retryable, fatal, exhausted) is reachable in isolation. The backoff is
patched out: what matters is that it happens and grows, not that the test waits.
"""

from __future__ import annotations

import asyncio

from lowhunt.config import ScanConfig
from lowhunt.errors import TransportError
from lowhunt.transport import Transport, Snapshot, RequestRecord


class Scripted(Transport):
    """A transport whose single-attempt work is a list of outcomes."""

    def __init__(self, config, script):
        super().__init__(config)
        self.script = list(script)
        self.calls = 0
        self._client = object()          # _send refuses to run without a client

    async def _attempt_once(self, http, method, url, *, merged, data, timeout, tags,
                            history):
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _config(retries: int = 2, backoff: float = 0.0) -> ScanConfig:
    return ScanConfig(targets=["http://h"], retries=retries, retry_backoff=backoff,
                      rate=0)


def _ok(status: int = 200) -> Snapshot:
    return Snapshot(request=RequestRecord(method="GET", url="http://h/x"), status=status)


def _boom(retryable: bool) -> TransportError:
    return TransportError("GET", "http://h/x", "connect timeout", retryable=retryable)


def _send(transport):
    return asyncio.run(transport._send_once(
        "GET", "http://h/x", headers=None, data=None, timeout=1.0,
        tags=(), history=(), client=transport._client))


def test_a_successful_first_attempt_does_not_retry() -> None:
    transport = Scripted(_config(), [_ok()])
    result = _send(transport)
    assert result is not None and result.status == 200
    assert transport.calls == 1
    assert transport.stats.retries == 0
    assert transport.stats.failures == 0


def test_a_retryable_error_is_retried_once_then_succeeds() -> None:
    transport = Scripted(_config(retries=2), [_boom(True), _ok(204)])
    result = _send(transport)
    assert result is not None and result.status == 204
    assert transport.calls == 2
    assert transport.stats.retries == 1
    assert transport.stats.failures == 1


def test_a_fatal_error_is_not_retried() -> None:
    transport = Scripted(_config(retries=3), [_boom(False), _ok()])
    result = _send(transport)
    assert transport.calls == 1                     # the second script entry is unused
    assert transport.stats.retries == 0
    assert result is not None and result.status == 0
    assert "connect timeout" in (result.error or "")


def test_exhausting_the_retries_reports_the_last_reason() -> None:
    transport = Scripted(_config(retries=2), [_boom(True), _boom(True), _boom(True)])
    result = _send(transport)
    assert transport.calls == 3                     # 1 try + 2 retries
    assert transport.stats.retries == 2
    assert transport.stats.failures == 3            # every attempt counted
    assert result is not None and "connect timeout" in (result.error or "")


def test_the_backoff_grows_between_attempts(monkeypatch) -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    transport = Scripted(_config(retries=2, backoff=0.5),
                         [_boom(True), _boom(True), _ok()])
    _send(transport)
    assert len(slept) == 2
    assert slept[1] > slept[0]                     # exponential, not flat
    assert slept[0] >= 0.5


def test_zero_retries_means_one_attempt() -> None:
    transport = Scripted(_config(retries=0), [_boom(True)])
    result = _send(transport)
    assert transport.calls == 1
    assert transport.stats.retries == 0
    assert result is not None and result.status == 0


def test_a_failed_snapshot_says_so_in_the_body_and_headers() -> None:
    transport = Scripted(_config(retries=0), [_boom(False)])
    result = _send(transport)
    assert result is not None
    assert result.status == 0
    assert result.body == b""
    assert result.error
