"""A1 wiring: a catalogue row becomes High only when the page answers the same
without a session.

The fingerprint stays the default. The upgrade happens only when a login was
configured (otherwise there is nothing to compare) and only when the anonymous
answer is the same document - a redirect, a 403 or a login form must leave the
original grade alone.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.exposures import GENERATED
from lowhunt.config import ScanConfig
from lowhunt.models import Severity, Target
from lowhunt.scope import Scope

AUTH = {
    "login_url": "https://example.com/login",
    "username": "u",
    "password": "p",
}


def _row():
    return next(c for c in GENERATED if c.entry.id == "LH-EXP-001")


def _body(row) -> bytes:
    return b"<html><body>" + b" ".join(row.entry.markers) + b" logged in dashboard</body></html>"


def _ctx(handler, auth_block) -> CheckContext:
    target = Target.parse("https://example.com")
    config = ScanConfig(targets=[target.url], rate=0, auth=auth_block)
    return CheckContext(config, FakeTransport(handler), target, Scope.from_target(target))


def _handler(row, anon_status: int = 200, anon_body: bytes | None = None, log: list | None = None):
    body = _body(row)

    def handler(url: str, kwargs):
        if log is not None:
            log.append(kwargs)
        if kwargs.get("anonymous"):
            return make_snapshot(url=url, status=anon_status,
                                 body=body if anon_body is None else anon_body)
        return make_snapshot(url=url, body=body)

    return handler


def test_same_body_without_session_is_high_and_confirmed():
    row = _row()
    ctx = _ctx(_handler(row), AUTH)
    findings = run(row().run(ctx, ctx.target))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.meta["severity_source"] == "confirmed-anonymous"
    assert finding.meta["similarity"] > 0.95


def test_redirect_without_session_keeps_the_fingerprint_grade():
    row = _row()
    ctx = _ctx(_handler(row, anon_status=302, anon_body=b""), AUTH)
    finding = run(row().run(ctx, ctx.target))[0]
    assert finding.severity is not Severity.HIGH
    assert finding.meta["severity_source"] != "confirmed-anonymous"


def test_login_page_without_session_keeps_the_fingerprint_grade():
    row = _row()
    login = b"<html><body><h1>Sign in</h1><form><input name=pw></form></body></html>"
    ctx = _ctx(_handler(row, anon_body=login), AUTH)
    finding = run(row().run(ctx, ctx.target))[0]
    assert finding.severity is not Severity.HIGH


def _nuclei_row():
    """A row imported from a nuclei template, not one of the 45 handwritten entries."""
    return next(c for c in GENERATED
                if c.entry.id.startswith("LH-NUC") and not c.entry.patterns
                and not c.entry.headers and len(c.entry.markers) >= 2)


def test_nuclei_row_escalates_the_same_way():
    # The escalation lives in ConsoleExposure, so it must not care whether the row
    # came from the handwritten catalogue or from an imported template.
    row = _nuclei_row()
    ctx = _ctx(_handler(row), AUTH)
    findings = run(row().run(ctx, ctx.target))
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].meta["severity_source"] == "confirmed-anonymous"


def test_nuclei_row_without_auth_stays_a_fingerprint():
    row = _nuclei_row()
    ctx = _ctx(_handler(row), {})
    finding = run(row().run(ctx, ctx.target))[0]
    assert finding.severity is not Severity.HIGH
    finding = run(row().run(ctx, ctx.target))[0]
    assert finding.severity is not Severity.HIGH


def test_without_auth_block_no_anonymous_request_is_made():
    row = _row()
    calls: list = []
    ctx = _ctx(_handler(row, log=calls), {})
    run(row().run(ctx, ctx.target))
    assert len(calls) == 1, "only the authenticated request should happen"
    assert not any(call.get("anonymous") for call in calls)
