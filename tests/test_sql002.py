"""LH-SQL-002: the time-based probe, off unless asked for (A4)."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.context import CheckContext
from lowhunt.checks.sqli import TimeBasedSqlCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target, Severity
from lowhunt.scope import Scope


def context(handler, timing: bool) -> CheckContext:
    config = ScanConfig(targets=["http://example.com"], timing=timing)
    target = Target.parse("http://example.com")
    return CheckContext(config, FakeTransport(handler), target, Scope(target, config))


def test_the_check_is_high_and_off_by_default():
    assert TimeBasedSqlCheck.meta.id == "LH-SQL-002"
    assert TimeBasedSqlCheck.meta.severity is Severity.HIGH
    assert ScanConfig(targets=["http://example.com"]).timing is False


def test_without_the_switch_no_request_is_made():
    calls = []

    def handler(url, kw):
        calls.append(url)
        return make_snapshot(url=url, body="ok")

    ctx = context(handler, timing=False)
    assert run(TimeBasedSqlCheck().run(ctx, ctx.target)) == []
    assert calls == []


def test_a_real_delay_becomes_a_finding():
    def handler(url, kw):
        slow = "sleep" in url
        return make_snapshot(url=url, body="ok", elapsed_ms=3000.0 if slow else 5.0)

    ctx = context(handler, timing=True)
    findings = run(TimeBasedSqlCheck().run(ctx, ctx.target))
    assert findings
    assert findings[0].meta["payload"] == "1 sleep(3)"
