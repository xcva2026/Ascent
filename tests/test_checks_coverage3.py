"""Coverage for source maps and the OAuth checks."""

from __future__ import annotations

from typing import Any

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.oauth import OAuthRedirectUriCheck, OAuthStateCheck
from lowhunt.checks.sourcemap import SourceMapExposureCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope

MAP_BODY = '{"version":3,"sources":["webpack:///src/app.ts"],"mappings":"AAAA","sourcesContent":["x"]}'


def make_ctx(handler=None, host: str = "example.com") -> CheckContext:
    target = Target.parse(f"https://{host}")
    transport = FakeTransport(handler or (lambda url, kw: None))
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        transport,  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )


# --------------------------------------------------------------------------- #
# LH-INF-009 source map
# --------------------------------------------------------------------------- #


def test_source_map_exposed():
    def handler(url: str, kw: dict[str, Any]):
        if url.endswith(".js.map"):
            return make_snapshot(url=url, status=200,
                                 headers={"content-type": "application/json"},
                                 body=MAP_BODY)
        return make_snapshot(url=url, status=404, body=b"")

    ctx = make_ctx(handler)
    obs = make_observation(
        url="https://example.com/",
        headers={"content-type": "text/html"},
        body="<html></html>",
        links=(),
    )
    obs.scripts = ("https://example.com/static/app.js",)
    out = run(SourceMapExposureCheck().run(ctx, obs))
    assert out
    assert out[0].severity.name == "LOW"


def test_no_map_file_is_silent():
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=404, body=b""))
    obs = make_observation(headers={"content-type": "text/html"})
    obs.scripts = ("https://example.com/static/app.js",)
    assert run(SourceMapExposureCheck().run(ctx, obs)) == []


def test_third_party_map_is_ignored():
    called: list[str] = []

    def handler(url: str, kw: dict[str, Any]):
        called.append(url)
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "application/json"}, body=MAP_BODY)

    ctx = make_ctx(handler)
    obs = make_observation(headers={"content-type": "text/html"})
    obs.scripts = ("https://cdn.other.test/lib.js",)
    assert run(SourceMapExposureCheck().run(ctx, obs)) == []
    assert called == []


def test_html_that_looks_like_map_is_not_a_map():
    """/app.js.map returning an HTML 200 must not be reported."""
    ctx = make_ctx(lambda url, kw: make_snapshot(
        url=url, status=200, headers={"content-type": "text/html"},
        body=b"<html><body>not found</body></html>"))
    obs = make_observation(headers={"content-type": "text/html"})
    obs.scripts = ("https://example.com/app.js",)
    assert run(SourceMapExposureCheck().run(ctx, obs)) == []


# --------------------------------------------------------------------------- #
# LH-OAU-001 / 002
# --------------------------------------------------------------------------- #


def obs_for(url: str):
    return make_observation(url=url, headers={"content-type": "text/html"})


def test_oauth_without_state_reported():
    url = ("https://example.com/authorize?response_type=code&client_id=abc"
           "&redirect_uri=https://example.com/cb&scope=openid")
    out = run(OAuthStateCheck().run(make_ctx(), obs_for(url)))
    assert out
    assert "state" in out[0].summary


def test_oauth_with_state_silent():
    url = ("https://example.com/authorize?response_type=code&client_id=abc"
           "&state=xyz123")
    assert run(OAuthStateCheck().run(make_ctx(), obs_for(url))) == []


def test_oauth_callback_is_not_the_request():
    url = "https://example.com/cb?code=abc123&state=xyz"
    assert run(OAuthStateCheck().run(make_ctx(), obs_for(url))) == []


def test_plain_query_is_not_oauth():
    url = "https://example.com/search?q=hello&page=2"
    assert run(OAuthStateCheck().run(make_ctx(), obs_for(url))) == []


def test_redirect_uri_wildcard_reported():
    url = "https://example.com/authorize?client_id=a&redirect_uri=https://example.com/*"
    out = run(OAuthRedirectUriCheck().run(make_ctx(), obs_for(url)))
    assert out
    assert "wildcard" in out[0].summary


def test_redirect_uri_fragment_reported():
    url = "https://example.com/authorize?client_id=a&redirect_uri=https://example.com/cb%23frag"
    out = run(OAuthRedirectUriCheck().run(make_ctx(), obs_for(url)))
    assert out
    assert "fragment" in out[0].summary


def test_exact_redirect_uri_silent():
    url = ("https://example.com/authorize?client_id=a"
           "&redirect_uri=https://example.com/callback")
    assert run(OAuthRedirectUriCheck().run(make_ctx(), obs_for(url))) == []
