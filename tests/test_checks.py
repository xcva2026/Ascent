"""Behavioural tests for the checks themselves.

Each check is driven with a scripted :class:`FakeTransport`, so a test asserts
on *what was sent* and *what came back* without a socket in sight. Snapshot
factories live in ``conftest``.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, urlsplit



from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.cache import SensitiveCachingCheck
from lowhunt.checks.cookies import (
    CookieMissingHttpOnlyCheck,
    CookieMissingSecureCheck,
    CookieSameSiteCheck,
    CookieScopeCheck,
    parse_set_cookie,
)
from lowhunt.checks.cors import CorsReflectionCheck
from lowhunt.checks.csrf import CsrfFormCheck
from lowhunt.checks.disclosure import StackTraceCheck
from lowhunt.checks.headers import (
    ClickjackingCheck,
    MissingCspCheck,
    MissingHstsCheck,
    MimeSniffingCheck,
    ServerVersionHeaderCheck,
    WeakCspCheck,
)
from lowhunt.checks.mixedcontent import MixedContentCheck
from lowhunt.checks.redirects import OpenRedirectCheck
from lowhunt.checks.xss import ReflectedInputCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Field, Form, Severity, Target
from lowhunt.scope import Scope


# --------------------------------------------------------------------------- #
# Harness
# --------------------------------------------------------------------------- #


def make_ctx(handler=None, host: str = "example.com", scheme: str = "https") -> CheckContext:
    target = Target.parse(f"{scheme}://{host}")
    transport = FakeTransport(handler or (lambda url, kw: None))
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        transport,  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )


def findings(check, ctx, observation):
    return run(check.run(ctx, observation))


# --------------------------------------------------------------------------- #
# Headers
# --------------------------------------------------------------------------- #


def test_hsts_missing_fires_once_per_origin():
    ctx = make_ctx()
    obs = make_observation(headers={"content-type": "text/html"})
    out = findings(MissingHstsCheck(), ctx, obs)
    assert len(out) == 1
    assert out[0].severity is Severity.LOW
    assert out[0].url == "https://example.com"


def test_hsts_present_is_silent():
    ctx = make_ctx()
    obs = make_observation(headers={
        "content-type": "text/html",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
    })
    assert findings(MissingHstsCheck(), ctx, obs) == []


def test_hsts_ignored_on_plain_http():
    ctx = make_ctx(scheme="http")
    obs = make_observation()
    assert findings(MissingHstsCheck(), ctx, obs) == []


def test_csp_missing_fires():
    ctx = make_ctx()
    obs = make_observation(headers={"content-type": "text/html"}, body="<html></html>")
    out = findings(MissingCspCheck(), ctx, obs)
    assert len(out) == 1
    assert out[0].check_id == "LH-HDR-003"


def test_csp_present_is_silent():
    ctx = make_ctx()
    obs = make_observation(
        headers={"content-type": "text/html", "content-security-policy": "default-src 'self'"},
        body="<html></html>",
    )
    assert findings(MissingCspCheck(), ctx, obs) == []


def test_csp_meta_tag_counts_as_present():
    ctx = make_ctx()
    obs = make_observation(
        headers={"content-type": "text/html"},
        body='<meta http-equiv="Content-Security-Policy" content="default-src self">',
    )
    assert findings(MissingCspCheck(), ctx, obs) == []


def test_weak_csp_flags_unsafe_inline():
    ctx = make_ctx()
    obs = make_observation(headers={
        "content-type": "text/html",
        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval'",
    }, body="<html></html>")
    out = findings(WeakCspCheck(), ctx, obs)
    assert len(out) == 1
    assert "unsafe-inline" in out[0].summary


def test_weak_csp_flags_wildcard():
    ctx = make_ctx()
    obs = make_observation(headers={
        "content-type": "text/html",
        "content-security-policy": "default-src *; object-src 'none'",
    }, body="<html></html>")
    assert findings(WeakCspCheck(), ctx, obs)


def test_strong_csp_is_silent():
    ctx = make_ctx()
    obs = make_observation(headers={
        "content-type": "text/html",
        "content-security-policy": (
            "default-src 'self'; script-src 'nonce-abc123'; object-src 'none'; "
            "frame-ancestors 'self'"
        ),
    }, body="<html></html>")
    assert findings(WeakCspCheck(), ctx, obs) == []


def test_clickjacking_fires_without_framing_headers():
    ctx = make_ctx()
    obs = make_observation(headers={"content-type": "text/html"}, body="<html><body>x</body></html>")
    out = findings(ClickjackingCheck(), ctx, obs)
    assert len(out) == 1


def test_clickjacking_satisfied_by_frame_ancestors():
    ctx = make_ctx()
    obs = make_observation(headers={
        "content-type": "text/html",
        "content-security-policy": "frame-ancestors 'none'",
    }, body="<html></html>")
    assert findings(ClickjackingCheck(), ctx, obs) == []


def test_nosniff_fires_and_clears():
    ctx = make_ctx()
    obs = make_observation(headers={"content-type": "text/html"})
    assert len(findings(MimeSniffingCheck(), ctx, obs)) == 1
    obs2 = make_observation(headers={"content-type": "text/html", "x-content-type-options": "nosniff"})
    assert findings(MimeSniffingCheck(), ctx, obs2) == []


def test_server_version_detected():
    ctx = make_ctx()
    obs = make_observation(headers={"content-type": "text/html", "server": "nginx/1.18.0"})
    out = findings(ServerVersionHeaderCheck(), ctx, obs)
    assert len(out) == 1
    assert "nginx/1.18.0" in out[0].summary


# --------------------------------------------------------------------------- #
# Cookies
# --------------------------------------------------------------------------- #


def test_parse_set_cookie():
    cookie = parse_set_cookie("sid=abc; Path=/; HttpOnly; SameSite=Lax")
    assert cookie is not None
    assert cookie.name == "sid"
    assert cookie.value == "abc"
    assert cookie.has("httponly")
    assert cookie.get("samesite").lower() == "lax"


def test_cookie_missing_secure():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("sid=abc; Path=/; HttpOnly",))
    out = findings(CookieMissingSecureCheck(), ctx, obs)
    assert len(out) == 1
    assert "sid" in out[0].title


def test_cookie_with_secure_is_silent():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("sid=abc; Secure; HttpOnly",))
    assert findings(CookieMissingSecureCheck(), ctx, obs) == []


def test_cookie_secure_check_skipped_on_http():
    ctx = make_ctx(scheme="http")
    obs = make_observation(set_cookies=("sid=abc",))
    assert findings(CookieMissingSecureCheck(), ctx, obs) == []


def test_cookie_missing_httponly_only_for_sessionish_names():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("sessionid=abc; Secure",))
    out = findings(CookieMissingHttpOnlyCheck(), ctx, obs)
    assert len(out) == 1
    assert out[0].confidence.name == "TENTATIVE"


def test_cookie_nonsession_name_not_flagged_for_httponly():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("theme=dark; Secure",))
    assert findings(CookieMissingHttpOnlyCheck(), ctx, obs) == []


def test_samesite_none_without_secure_is_reported():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("sid=a; HttpOnly; SameSite=None",))
    out = findings(CookieSameSiteCheck(), ctx, obs)
    kinds = {f.meta.get("slot") for f in out}
    assert any("samesite-none" in str(k) for k in kinds)


def test_samesite_none_with_secure_is_accepted():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("sid=a; Secure; HttpOnly; SameSite=None",))
    assert findings(CookieSameSiteCheck(), ctx, obs) == []


def test_cookie_scope_parent_domain():
    ctx = make_ctx(host="app.example.com")
    obs = make_observation(set_cookies=("sid=a; Domain=.example.com; Secure; Path=/",))
    out = findings(CookieScopeCheck(), ctx, obs)
    assert len(out) == 1
    assert out[0].severity is Severity.MEDIUM


def test_multiple_set_cookie_headers_are_all_read():
    ctx = make_ctx()
    obs = make_observation(set_cookies=("a=1", "b=2", "c=3; Secure"))
    out = findings(CookieMissingSecureCheck(), ctx, obs)
    assert len(out) == 2


# --------------------------------------------------------------------------- #
# CORS
# --------------------------------------------------------------------------- #


def _cors_transport(acao_for) -> FakeTransport:
    def handler(url: str, kw: dict[str, Any]):
        origin = (kw.get("headers") or {}).get("Origin", "")
        acao, acac = acao_for(origin)
        headers = {"content-type": "text/html"}
        if acao:
            headers["access-control-allow-origin"] = acao
        if acac:
            headers["access-control-allow-credentials"] = acac
        return make_snapshot(url=url, headers=headers, body="<html></html>")

    return FakeTransport(handler)


def test_cors_reflection_with_credentials_is_medium():
    ctx = make_ctx()
    ctx.transport = _cors_transport(lambda origin: (origin, "true"))
    out = run(CorsReflectionCheck().run(ctx, ctx.target))
    assert out
    assert max(f.severity for f in out) is Severity.MEDIUM
    assert any("credentials" in f.title.lower() or "reflect" in f.title.lower() for f in out)


def test_cors_wildcard_without_credentials_is_silent():
    ctx = make_ctx()
    ctx.transport = _cors_transport(lambda origin: ("*", ""))
    assert run(CorsReflectionCheck().run(ctx, ctx.target)) == []


def test_cors_exact_origin_only_is_silent():
    ctx = make_ctx()

    def handler(url, kw):
        origin = (kw.get("headers") or {}).get("Origin", "")
        allowed = origin if origin == "https://example.com" else ""
        headers = {"content-type": "text/html"}
        if allowed:
            headers["access-control-allow-origin"] = allowed
            headers["access-control-allow-credentials"] = "true"
        return make_snapshot(url=url, headers=headers, body="")

    ctx.transport = FakeTransport(handler)
    assert run(CorsReflectionCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# Disclosure
# --------------------------------------------------------------------------- #


def test_python_traceback_detected():
    ctx = make_ctx()
    body = (
        "<h1>Server Error</h1><pre>Traceback (most recent call last):\n"
        '  File "/srv/app/views.py", line 42, in handler\n'
        "    raise ValueError('boom')\nValueError: boom</pre>"
    )
    obs = make_observation(url="https://example.com/boom", status=500,
                           headers={"content-type": "text/html"}, body=body)
    out = findings(StackTraceCheck(), ctx, obs)
    assert out
    assert any("python" in f.title.lower() for f in out)
    assert out[0].severity is Severity.MEDIUM


def test_sql_error_detected():
    ctx = make_ctx()
    body = "You have an error in your SQL syntax; check the manual near 'SELECT' at line 1"
    obs = make_observation(url="https://example.com/q", body=body,
                           headers={"content-type": "text/html"})
    out = findings(StackTraceCheck(), ctx, obs)
    assert any("sql" in f.title.lower() for f in out)


def test_clean_error_page_produces_nothing():
    ctx = make_ctx()
    obs = make_observation(url="https://example.com/x", status=404,
                           headers={"content-type": "text/html"},
                           body="<h1>Not Found</h1><p>Sorry.</p>")
    assert findings(StackTraceCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# Reflection
# --------------------------------------------------------------------------- #


def _echo_transport(template: str) -> FakeTransport:
    def handler(url: str, kw: dict[str, Any]):
        query = parse_qs(urlsplit(url).query)
        value = next(iter(query.values()), [""])[0]
        return make_snapshot(
            url=url,
            headers={"content-type": "text/html"},
            body=template.format(value=value),
        )

    return FakeTransport(handler)


def test_unescaped_reflection_is_reported():
    ctx = make_ctx()
    ctx.transport = _echo_transport("<html><body><p>Hello {value}</p></body></html>")
    obs = make_observation(url="https://example.com/search?q=test",
                           headers={"content-type": "text/html"},
                           body="<html><body></body></html>")
    out = findings(ReflectedInputCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.LOW


def test_escaped_reflection_is_only_informational():
    ctx = make_ctx()

    def handler(url, kw):
        query = parse_qs(urlsplit(url).query)
        value = next(iter(query.values()), [""])[0]
        escaped = value.replace("<", "&lt;").replace(">", "&gt;")
        return make_snapshot(url=url, headers={"content-type": "text/html"},
                             body=f"<html><body>{escaped}</body></html>")

    ctx.transport = FakeTransport(handler)
    obs = make_observation(url="https://example.com/search?q=test",
                           headers={"content-type": "text/html"})
    out = findings(ReflectedInputCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.INFO


def test_no_reflection_no_finding():
    ctx = make_ctx()
    ctx.transport = FakeTransport(lambda url, kw: make_snapshot(
        url=url, headers={"content-type": "text/html"}, body="<html>static</html>"))
    obs = make_observation(url="https://example.com/search?q=test",
                           headers={"content-type": "text/html"})
    assert findings(ReflectedInputCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# Open redirect
# --------------------------------------------------------------------------- #


def test_open_redirect_detected():
    ctx = make_ctx()

    def handler(url, kw):
        query = parse_qs(urlsplit(url).query)
        target_url = query.get("next", [""])[0]
        return make_snapshot(url=url, status=302,
                             headers={"location": target_url}, body="")

    ctx.transport = FakeTransport(handler)
    obs = make_observation(url="https://example.com/login?next=/home",
                           headers={"content-type": "text/html"})
    out = findings(OpenRedirectCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.MEDIUM


def test_safe_redirect_produces_nothing():
    ctx = make_ctx()
    ctx.transport = FakeTransport(lambda url, kw: make_snapshot(
        url=url, status=302, headers={"location": "/dashboard"}, body=""))
    obs = make_observation(url="https://example.com/login?next=/home",
                           headers={"content-type": "text/html"})
    assert findings(OpenRedirectCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# CSRF
# --------------------------------------------------------------------------- #


def test_csrf_form_without_token():
    ctx = make_ctx()
    form = Form(action="https://example.com/transfer", method="post",
                fields=(Field("amount"), Field("to")))
    obs = make_observation(url="https://example.com/transfer",
                           headers={"content-type": "text/html"},
                           body="<html></html>", forms=(form,))
    out = findings(CsrfFormCheck(), ctx, obs)
    assert len(out) == 1
    assert out[0].severity is Severity.LOW


def test_csrf_form_with_token_is_silent():
    ctx = make_ctx()
    form = Form(action="/transfer", method="post",
                fields=(Field("csrf_token"), Field("amount")))
    obs = make_observation(forms=(form,), headers={"content-type": "text/html"})
    assert findings(CsrfFormCheck(), ctx, obs) == []


def test_csrf_mitigated_by_samesite_cookie():
    ctx = make_ctx()
    form = Form(action="/transfer", method="post", fields=(Field("amount"),))
    obs = make_observation(
        forms=(form,),
        headers={"content-type": "text/html"},
        set_cookies=("sessionid=abc; Secure; HttpOnly; SameSite=Strict",),
    )
    assert findings(CsrfFormCheck(), ctx, obs) == []


def test_get_form_with_benign_action_is_ignored():
    ctx = make_ctx()
    form = Form(action="/search", method="get", fields=(Field("q"),))
    obs = make_observation(forms=(form,), headers={"content-type": "text/html"})
    assert findings(CsrfFormCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# Misc
# --------------------------------------------------------------------------- #


def test_mixed_content_flags_http_script():
    ctx = make_ctx()
    body = '<html><head><script src="http://cdn.example.net/x.js"></script></head></html>'
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    out = findings(MixedContentCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.LOW


def test_mixed_content_clean_page():
    ctx = make_ctx()
    body = '<html><head><script src="https://cdn.example.net/x.js"></script></head></html>'
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    assert findings(MixedContentCheck(), ctx, obs) == []


def test_cacheable_password_page_flagged():
    ctx = make_ctx()
    body = '<html><body><form><input type="password" name="pw"></form></body></html>'
    obs = make_observation(
        url="https://example.com/login",
        headers={"content-type": "text/html", "x-cache": "HIT"},
        body=body,
    )
    out = findings(SensitiveCachingCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.LOW


def test_no_store_is_silent():
    ctx = make_ctx()
    body = '<html><body><input type="password"></body></html>'
    obs = make_observation(
        headers={"content-type": "text/html", "cache-control": "no-store", "x-cache": "MISS"},
        body=body,
    )
    assert findings(SensitiveCachingCheck(), ctx, obs) == []
