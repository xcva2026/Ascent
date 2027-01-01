"""Session replay: logout either invalidates the session or it does not."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.sessionreplay import SessionReplayCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.scope import Scope

SITE = "https://portal.example.com"
MARKER = "Signed in"


def test_the_check_declares_its_identity() -> None:
    assert SessionReplayCheck.meta.id == "LH-RPL-001"
    assert SessionReplayCheck.meta.severity is Severity.MEDIUM


def scan(handler, **over):
    auth = {
        "login_url": "/login",
        "username": "alice",
        "password": "hunter2",
        "success_marker": MARKER,
        "protected_paths": ["/session-area"],
        "logout_url": "/logout",
    }
    auth.update(over)
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0, auth=auth),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(SessionReplayCheck().run(ctx, target))


def server(logout_invalidates: bool):
    """A server whose logout may or may not destroy the session."""
    state = {"alive": False, "value": ""}

    def handler(url, kwargs):
        cookie = (kwargs.get("headers") or {}).get("Cookie", "")
        if url.endswith("/login"):
            state["alive"] = True
            state["value"] = "abc123"
            return make_snapshot(url=url, body="<html><body>" + MARKER + "</body></html>",
                                 headers={"Content-Type": "text/html"},
                                 set_cookies=("session=abc123; Path=/; HttpOnly",))
        if url.endswith("/logout"):
            if logout_invalidates:
                state["alive"] = False
            return make_snapshot(url=url, body="<html><body>signed out</body></html>",
                                 headers={"Content-Type": "text/html"})
        if url.endswith("/session-area"):
            if state["alive"] and cookie.endswith(state["value"]):
                return make_snapshot(url=url, body="<html><body>" + MARKER + "</body></html>",
                                     headers={"Content-Type": "text/html"})
            return make_snapshot(url=url, status=401, body="<html><body>login required</body></html>")
        return make_snapshot(url=url, status=404, body="nope")

    return handler


def test_a_session_that_survives_logout_is_reported() -> None:
    findings = scan(server(logout_invalidates=False))
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "logout" in findings[0].title


def test_a_logout_that_invalidates_the_session_is_silent() -> None:
    assert scan(server(logout_invalidates=True)) == []


def test_a_login_without_a_cookie_is_not_evidence() -> None:
    def handler(url, kwargs):
        if url.endswith("/login"):
            return make_snapshot(url=url, body='{"token": "x"}',
                                 headers={"Content-Type": "application/json"})
        return make_snapshot(url=url, status=401, body="no")

    assert scan(handler) == []


def test_a_protected_page_that_never_worked_is_not_evidence() -> None:
    def handler(url, kwargs):
        if url.endswith("/login"):
            return make_snapshot(url=url, body="ok", set_cookies=("session=abc; Path=/",))
        return make_snapshot(url=url, status=401, body="denied")

    assert scan(handler) == []


def test_no_auth_block_means_no_probe() -> None:
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(SessionReplayCheck().run(ctx, target)) == []


def test_the_logout_url_can_be_configured() -> None:
    seen: list[str] = []

    def handler(url, kwargs):
        seen.append(url)
        if url.endswith("/login"):
            return make_snapshot(url=url, body="ok", set_cookies=("session=abc;",))
        if url.endswith("/session-area"):
            return make_snapshot(url=url, body="<html><body>" + MARKER + "</body></html>",
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="bye")

    scan(handler, logout_url="/sign-out")
    assert any(url.endswith("/sign-out") for url in seen)
