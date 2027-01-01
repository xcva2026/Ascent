"""Session fixation: the server either honours a planted id or it does not."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.fixation import SessionFixationCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.scope import Scope

SITE = "https://portal.example.com"
MARKER = "Signed in as alice"


def test_the_check_declares_its_identity() -> None:
    assert SessionFixationCheck.meta.id == "LH-FIX-001"
    assert SessionFixationCheck.meta.severity is Severity.HIGH


def auth(**over) -> dict:
    base = {
        "login_url": "/login",
        "username": "alice",
        "password": "hunter2",
        "success_marker": MARKER,
        "protected_paths": ["/account"],
    }
    base.update(over)
    return base


def scan(handler, **over):
    target = Target.parse(SITE)
    ctx = CheckContext(
        ScanConfig(targets=[SITE], rate=0, auth=auth(**over)),
        FakeTransport(handler),  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )
    return run(SessionFixationCheck().run(ctx, target))


def vulnerable(url, kwargs):
    """A server that keeps whatever id the client presented."""
    cookie = (kwargs.get("headers") or {}).get("Cookie", "")
    if url.endswith("/login"):
        return make_snapshot(url=url, status=302,
                             headers={"Set-Cookie": cookie + "; Path=/"})
    if cookie.startswith("session=lhfix"):
        return make_snapshot(url=url, body="<html><body>" + MARKER + "</body></html>",
                             headers={"Content-Type": "text/html"})
    return make_snapshot(url=url, status=401, body="<html><body>denied</body></html>")


def hardened(url, kwargs):
    """A server that always issues its own id and ignores the presented one."""
    if url.endswith("/login"):
        return make_snapshot(url=url, status=302,
                             headers={"Set-Cookie": "session=fresh; Path=/"})
    cookie = (kwargs.get("headers") or {}).get("Cookie", "")
    if cookie == "session=fresh":
        return make_snapshot(url=url, body="<html><body>" + MARKER + "</body></html>",
                             headers={"Content-Type": "text/html"})
    return make_snapshot(url=url, status=401, body="<html><body>denied</body></html>")


def test_a_planted_id_that_still_works_is_a_finding() -> None:
    findings = scan(vulnerable)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "session" in findings[0].title


def test_a_server_that_reissues_the_id_is_silent() -> None:
    assert scan(hardened) == []


def test_without_an_auth_block_nothing_is_probed() -> None:
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(SessionFixationCheck().run(ctx, target)) == []


def test_a_login_that_fails_is_not_evidence() -> None:
    def broken(url, kwargs):
        return make_snapshot(url=url, status=500, body="boom")

    assert scan(broken) == []


def test_the_cookie_name_can_be_configured() -> None:
    seen = {}

    def handler(url, kwargs):
        seen.update(kwargs.get("headers") or {})
        return make_snapshot(url=url, status=302, headers={"Set-Cookie": "sid=x"})

    scan(handler, cookie_name="sid")
    assert seen.get("Cookie", "").startswith("sid=lhfix")


def test_a_protected_page_that_does_not_show_the_marker_is_not_evidence() -> None:
    def handler(url, kwargs):
        if url.endswith("/login"):
            return make_snapshot(url=url, status=302, headers={"Set-Cookie": "session=x"})
        return make_snapshot(url=url, body="<html><body>welcome, guest</body></html>",
                             headers={"Content-Type": "text/html"})

    assert scan(handler) == []
