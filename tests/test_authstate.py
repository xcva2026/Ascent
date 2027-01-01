"""A1: the two-response comparison, and the cases where it must stay quiet.

Every negative case here is a real shape: a login redirect, a 403, a login form
that returns 200, and a page whose two versions differ in length. All four must
come back as "not a leak" - a false High on an admin panel costs more trust than
ten missed panels.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.authstate import PROTECTED, UNKNOWN, UNPROTECTED, compare
from lowhunt.checks.base import CheckContext
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope

URL = "https://example.com/admin"
DASHBOARD = "<html><body><h1>Admin</h1><p>" + ("order row; " * 40) + "</p></body></html>"
LOGIN = "<html><body><h1>Sign in</h1><form><input name=pw></form></body></html>"


def _ctx(handler) -> CheckContext:
    target = Target.parse("https://example.com")
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        FakeTransport(handler),
        target,
        Scope.from_target(target),
    )


def _pair(authenticated: str, anonymous: str, anon_status: int = 200):
    def handler(url: str, kwargs):
        if kwargs.get("anonymous"):
            return make_snapshot(url=url, status=anon_status, body=anonymous,
                                 headers={"content-type": "text/html"})
        return make_snapshot(url=url, body=authenticated, headers={"content-type": "text/html"})

    return handler


def test_same_page_with_and_without_session_is_unprotected():
    result = run(compare(_ctx(_pair(DASHBOARD, DASHBOARD)), URL))
    assert result.verdict == UNPROTECTED
    assert result.unprotected is True
    assert result.similarity > 0.99


def test_redirect_to_login_is_protected():
    result = run(compare(_ctx(_pair(DASHBOARD, "", anon_status=302)), URL))
    assert result.verdict == PROTECTED
    assert result.anonymous_status == 302


def test_forbidden_is_protected():
    result = run(compare(_ctx(_pair(DASHBOARD, "denied", anon_status=403)), URL))
    assert result.verdict == PROTECTED


def test_login_page_with_200_is_protected():
    result = run(compare(_ctx(_pair(DASHBOARD, LOGIN)), URL))
    assert result.verdict == PROTECTED
    assert result.similarity < 0.6


def test_ambiguous_middle_band_stays_unknown():
    """Bodies that share most of their text are neither proof nor clearance."""
    base = "the quick brown fox jumps " * 160          # ~4160 chars
    similar = base[:3760] + "X" * 400                  # last ~10% replaced
    result = run(compare(_ctx(_pair(base, similar)), URL))
    assert 0.6 <= result.similarity < 0.95, result.similarity
    assert result.verdict == UNKNOWN


def test_failed_request_is_unknown_not_protected():
    def handler(url: str, kwargs):
        return None

    result = run(compare(_ctx(handler), URL))
    assert result.verdict == UNKNOWN
