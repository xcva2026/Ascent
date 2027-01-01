"""Coverage for the remaining untested checks found by the gate."""

from __future__ import annotations

from typing import Any

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.cache import VaryOriginCheck
from lowhunt.checks.cors import CorsPreflightCheck
from lowhunt.checks.disclosure import (
    CommentDisclosureCheck,
    DebugConsoleCheck,
    PathDisclosureCheck,
    SourceLeakCheck,
)
from lowhunt.checks.headers import (
    IsolationHeadersCheck,
    LegacyXssProtectionCheck,
    PermissionsPolicyCheck,
    ReferrerPolicyCheck,
    WeakHstsCheck,
)
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope


def make_ctx(handler=None, host: str = "example.com", scheme: str = "https") -> CheckContext:
    target = Target.parse(f"{scheme}://{host}")
    transport = FakeTransport(handler or (lambda url, kw: None))
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        transport,  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )


def html_obs(body: str = "<html><body>x</body></html>", **headers: str):
    base = {"content-type": "text/html"}
    base.update(headers)
    return make_observation(headers=base, body=body)


# --------------------------------------------------------------------------- #
# LH-HDR-002 weak HSTS
# --------------------------------------------------------------------------- #


def test_hsts_short_max_age_reported():
    obs = html_obs(**{"strict-transport-security": "max-age=300"})
    out = run(WeakHstsCheck().run(make_ctx(), obs))
    assert out
    assert "includeSubDomains" in out[0].summary


def test_hsts_strong_policy_silent():
    obs = html_obs(**{"strict-transport-security": "max-age=31536000; includeSubDomains"})
    assert run(WeakHstsCheck().run(make_ctx(), obs)) == []


def test_hsts_absent_is_not_this_check():
    """Missing HSTS belongs to LH-HDR-001, not here."""
    assert run(WeakHstsCheck().run(make_ctx(), html_obs())) == []


# --------------------------------------------------------------------------- #
# LH-HDR-007 / 008 / 009 / 010
# --------------------------------------------------------------------------- #


def test_referrer_policy_missing_reported():
    out = run(ReferrerPolicyCheck().run(make_ctx(), html_obs()))
    assert out
    assert "No Referrer-Policy" in out[0].summary


def test_referrer_policy_unsafe_reported():
    out = run(ReferrerPolicyCheck().run(
        make_ctx(), html_obs(**{"referrer-policy": "unsafe-url"})))
    assert out


def test_referrer_policy_good_silent():
    obs = html_obs(**{"referrer-policy": "strict-origin-when-cross-origin"})
    assert run(ReferrerPolicyCheck().run(make_ctx(), obs)) == []


def test_permissions_policy_missing_reported():
    assert run(PermissionsPolicyCheck().run(make_ctx(), html_obs()))


def test_permissions_policy_present_silent():
    obs = html_obs(**{"permissions-policy": "camera=(), microphone=()"})
    assert run(PermissionsPolicyCheck().run(make_ctx(), obs)) == []


def test_isolation_headers_missing_reported():
    out = run(IsolationHeadersCheck().run(make_ctx(), html_obs()))
    assert out
    assert "cross-origin-opener-policy" in out[0].summary


def test_isolation_headers_present_silent():
    obs = html_obs(**{
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
    })
    assert run(IsolationHeadersCheck().run(make_ctx(), obs)) == []


def test_legacy_xss_protection_flagged():
    out = run(LegacyXssProtectionCheck().run(
        make_ctx(), html_obs(**{"x-xss-protection": "1; mode=block"})))
    assert out


def test_legacy_xss_protection_zero_is_correct():
    obs = html_obs(**{"x-xss-protection": "0"})
    assert run(LegacyXssProtectionCheck().run(make_ctx(), obs)) == []


# --------------------------------------------------------------------------- #
# LH-INF-002 / 003 / 004 / 005
# --------------------------------------------------------------------------- #


def test_debug_console_reference_reported():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html><a href='/actuator/env'>env</a></html>")
    out = run(DebugConsoleCheck().run(make_ctx(), obs))
    assert out
    assert out[0].confidence.name == "TENTATIVE"


def test_no_debug_console_silent():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html><body>plain</body></html>")
    assert run(DebugConsoleCheck().run(make_ctx(), obs)) == []


def test_path_disclosure_reported():
    obs = make_observation(
        headers={"content-type": "text/html"},
        body="<html>error at /var/www/app/views.py from 10.4.2.9</html>",
    )
    out = run(PathDisclosureCheck().run(make_ctx(), obs))
    assert out
    assert any("/var/www" in m for m in out[0].evidence.matched)


def test_clean_page_has_no_path_disclosure():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html><body>hello</body></html>")
    assert run(PathDisclosureCheck().run(make_ctx(), obs)) == []


def test_sensitive_comment_reported():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html></html>",
                           comments=("internal note: staging admin at /admin-old",))
    out = run(CommentDisclosureCheck().run(make_ctx(), obs))
    assert out


def test_token_in_comment_is_medium():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html></html>",
                           comments=("apikey=ghp_abcdefghijklmnopqrstuvwxyz012345",))
    out = run(CommentDisclosureCheck().run(make_ctx(), obs))
    assert any(f.severity.name == "MEDIUM" for f in out)


def test_benign_comment_silent():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html></html>",
                           comments=("build: 2026-01-01",))
    assert run(CommentDisclosureCheck().run(make_ctx(), obs)) == []


def test_php_source_served_as_text():
    snap = make_snapshot(url="https://example.com/config.php.bak", status=200,
                         headers={"content-type": "text/plain"},
                         body=b"<?php $db = 'x'; ?>")
    obs = make_observation(headers={"content-type": "text/plain"},
                           body="<?php $db = 'x'; ?>")
    obs.snapshot = snap
    out = run(SourceLeakCheck().run(make_ctx(), obs))
    assert out
    assert out[0].severity.name == "MEDIUM"


def test_html_is_not_source_leak():
    obs = make_observation(headers={"content-type": "text/html"},
                           body="<html><body>ok</body></html>")
    assert run(SourceLeakCheck().run(make_ctx(), obs)) == []


# --------------------------------------------------------------------------- #
# LH-COR-002 preflight
# --------------------------------------------------------------------------- #


def test_preflight_advertising_risky_methods():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=200, headers={
            "access-control-allow-methods": "GET, PUT, DELETE",
            "access-control-allow-headers": "content-type, authorization, x-custom-probe",
        }, body=b"")

    ctx = make_ctx(handler)
    out = run(CorsPreflightCheck().run(ctx, ctx.target))
    assert out
    assert "PUT" in out[0].summary


def test_preflight_clean_silent():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=200, headers={
            "access-control-allow-methods": "GET, POST",
        }, body=b"")

    ctx = make_ctx(handler)
    assert run(CorsPreflightCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# LH-CAC-002 Vary: Origin
# --------------------------------------------------------------------------- #


def test_missing_vary_origin_reported():
    obs = make_observation(headers={
        "content-type": "text/html",
        "access-control-allow-origin": "https://example.com",
    })
    out = run(VaryOriginCheck().run(make_ctx(), obs))
    assert out
    assert out[0].severity.name == "INFO"


def test_vary_origin_present_silent():
    obs = make_observation(headers={
        "content-type": "text/html",
        "access-control-allow-origin": "https://example.com",
        "vary": "Origin",
    })
    assert run(VaryOriginCheck().run(make_ctx(), obs)) == []


def test_wildcard_acao_needs_no_vary():
    obs = make_observation(headers={
        "content-type": "text/html",
        "access-control-allow-origin": "*",
    })
    assert run(VaryOriginCheck().run(make_ctx(), obs)) == []
