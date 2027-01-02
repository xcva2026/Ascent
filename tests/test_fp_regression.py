"""False-positive regression corpus.

Each test pins one response shape that used to fire, or plausibly would fire, a
rule on a target that has no problem. When a new rule lands, the cheapest way
to prove it is honest is to add its near-miss shape here - the lab proves a
rule fires on the defect; this file proves it stays quiet on the lookalike.
"""

from __future__ import annotations

import pytest

from lowhunt.checks import ai_exposure, server_depth
from lowhunt.headers import Headers
from lowhunt.models import Observation
from lowhunt.snapshot import RequestRecord, Snapshot


def snap(url: str, body: str, status: int = 200,
         headers: tuple[tuple[str, str], ...] = ()) -> Snapshot:
    return Snapshot(
        request=RequestRecord("GET", url),
        status=status,
        headers=Headers(headers or (("Content-Type", "text/html; charset=utf-8"),)),
        body=body.encode("utf-8"),
    )


def obs(url: str, body: str, *, status: int = 200, inline_js: tuple[str, ...] = (),
        headers: tuple[tuple[str, str], ...] = (), forms: tuple = ()) -> Observation:
    return Observation(url=url, snapshot=snap(url, body, status, headers),
                       inline_js=inline_js, forms=forms)


class Ctx:
    """Minimal context: canned responses keyed by URL, real claim/budget surface."""

    def __init__(self, responses: dict[str, Snapshot] | None = None):
        from lowhunt.config import ScanConfig

        self.config = ScanConfig(targets=["http://h/"], auth={})
        self.responses = responses or {}
        self._claims: dict[str, int] = {}

    @property
    def budget_left(self) -> int:
        return 100

    @property
    def root(self) -> str:
        return "http://h/"

    def url(self, path: str) -> str:
        return "http://h/" + path.lstrip("/")

    def claim(self, key: str, limit: int) -> bool:
        used = self._claims.get(key, 0)
        if used >= limit:
            return False
        self._claims[key] = used + 1
        return True

    async def get(self, url, **kwargs):
        return self.responses.get(url)

    async def post(self, url, **kwargs):
        return self.responses.get(url)


# --------------------------------------------------------------------------- #
# redirect hops: a 302 without security headers is a hop, not a finding
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_redirect_hop_is_not_a_missing_header_finding():
    page = obs("http://h/old", "", status=302,
               headers=(("Location", "/new"),))
    for check in (check_cls() for check_cls in
                  (_missing_csp, _missing_frame, _missing_nosniff)):
        assert await check.run(Ctx(), page) == []


def _missing_csp():
    from lowhunt.checks.headers import MissingCspCheck

    return MissingCspCheck()


def _missing_frame():
    from lowhunt.checks.headers import ClickjackingCheck

    return ClickjackingCheck()


def _missing_nosniff():
    from lowhunt.checks.headers import MimeSniffingCheck

    return MimeSniffingCheck()


# --------------------------------------------------------------------------- #
# login probes: 405 action, 200 "ok" stub and generic "not found" are not findings
# --------------------------------------------------------------------------- #


_LOGIN_FORM_BODY = ('<html><body><form method="post" action="/login">'
                    '<input name="user"><input type="password" name="password">'
                    "</form></body></html>")


@pytest.mark.asyncio
@pytest.mark.parametrize("status,body", [
    (405, "<html><body>method not allowed</body></html>"),
    (200, "<html><body>ok</body></html>"),
    (404, "<html><body>not found</body></html>"),
])
async def test_login_rate_limit_stays_quiet_on_non_login_endpoints(status, body):
    page = obs("http://h/login", _LOGIN_FORM_BODY, forms=_login_form())
    ctx = Ctx({("http://h/login"): snap("http://h/login", body, status)})
    assert await server_depth.LoginNoRateLimitCheck().run(ctx, page) == []


def _login_form():
    from lowhunt.models import Field, Form

    return (Form(action="/login", method="post",
                 fields=(Field("user"), Field("password", type="password"))),)


# --------------------------------------------------------------------------- #
# AI endpoints: HTML answers, empty lists and auth rejections are not exposure
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_ai_checks_stay_quiet_on_lookalikes():
    from lowhunt.models import Target

    target = Target.parse("http://h/")
    for body in ("<html><body>not found</body></html>", '{"models": []}',
                 '{"error": "forbidden"}'):
        ctx = Ctx({"http://h/api/tags": snap("http://h/api/tags", body)})
        assert await ai_exposure.OllamaExposedCheck().run(ctx, target) == []

    ctx = Ctx({"http://h/health/liveliness": snap("http://h/health/liveliness", "ok")})
    assert await ai_exposure.LiteLlmExposedCheck().run(ctx, target) == []

    ctx = Ctx({"http://h/mcp": snap("http://h/mcp", '{"error":"unauthorized"}', 401)})
    assert await ai_exposure.McpHttpExposedCheck().run(ctx, target) == []


# --------------------------------------------------------------------------- #
# actuator health is not env exposure
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_actuator_health_is_not_environment_exposure():
    from lowhunt.models import Target

    target = Target.parse("http://h/")
    from lowhunt.checks.adminpanel import ActuatorExposureCheck

    assert await ActuatorExposureCheck().run(Ctx(), target) == []


# --------------------------------------------------------------------------- #
# the window.open helper ignores a constant target
# --------------------------------------------------------------------------- #


def test_window_open_with_constant_target_is_not_dom_redirect():
    from lowhunt.checks.client_depth import window_open_from_location

    assert window_open_from_location(("window.open('/docs/help');",)) == []


def test_every_fp_test_targets_an_observation_check():
    """The corpus stays honest: every check named here is a real registered rule."""
    from lowhunt.registry import discover

    ids = {meta.id for meta in discover()}
    for check_id in ("LH-HDR-003", "LH-HDR-005", "LH-HDR-006", "LH-ATH-001",
                     "LH-AI-001", "LH-AI-006", "LH-AI-007", "LH-INF-011"):
        assert check_id in ids, check_id
