"""Wave 3: header/cookie/cache details, API behaviour, certificate lifetime.

One positive case per check plus negatives where a false positive would be
plausible (duplicate CSP, JSONP, __type, security.txt).
"""

from __future__ import annotations

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.wave3a import (
    CacheAgeConflictCheck,
    CharsetMismatchCheck,
    ConnectMethodCheck,
    CookieWithoutPathCheck,
    CspDataSchemeCheck,
    CsrfCookieWithoutSameSiteCheck,
    InvalidReferrerPolicyCheck,
    LongLivedSessionCookieCheck,
    MalformedPermissionsPolicyCheck,
    MultipleCspCheck,
    PublicCachedSetCookieCheck,
)
from lowhunt.checks.wave3b import (
    CertificateExpiryCheck,
    DataUriRedirectCheck,
    DebugTokenHeaderCheck,
    EmailInCommentCheck,
    JsonpCallbackCheck,
    PoweredByVersionCheck,
    SchemeMismatchCorsCheck,
    SecretsInWindowGlobalCheck,
    SecurityTxtWithoutContactCheck,
    SpecListsInternalPathsCheck,
    TokenInGetFormCheck,
    TokenInLocalStorageCheck,
    TypeMetaAllowedCheck,
    WildcardCorsWithCredentialsCheck,
)
from lowhunt.config import ScanConfig
from lowhunt.models import Field, Form, Target
from lowhunt.scope import Scope

TEXT = {"content-type": "text/html; charset=utf-8"}


def context(target="https://example.com/", transport=None):
    parsed = Target.parse(target)
    return CheckContext(ScanConfig(targets=[target], rate=0), transport, parsed, Scope.from_target(parsed))


def obs(url="https://example.com/", body="<html>x</html>", **kw):
    observation = make_observation(url=url, body=body, headers=TEXT, **kw)
    return observation


def with_headers(observation, **headers):
    observation.snapshot = make_snapshot(headers={**TEXT, **headers})
    return observation


def fired(check, observation, ctx=None):
    return run(check.run(ctx or context(), observation))


# -- headers ---------------------------------------------------------------- #

def test_unknown_referrer_policy():
    assert fired(InvalidReferrerPolicyCheck(), with_headers(obs(), **{"referrer-policy": "origin-when-x"}))
    policy = {"referrer-policy": "strict-origin-when-cross-origin"}
    assert fired(InvalidReferrerPolicyCheck(), with_headers(obs(), **policy)) == []


class _DoubleCsp:
    """Minimal stand-in: the check only needs header() and headers_multi()."""

    def headers_multi(self, name):
        return ["default-src 'self'", "script-src 'none'"] if name == "content-security-policy" else []

    def header(self, name, default=""):
        return default


def test_duplicate_csp():
    observation = obs()
    observation.snapshot = _DoubleCsp()
    assert fired(MultipleCspCheck(), observation)


def test_csp_data_scheme():
    loose = {"content-security-policy": "script-src 'self' data:"}
    assert fired(CspDataSchemeCheck(), with_headers(obs(), **loose))
    tight = {"content-security-policy": "script-src 'self'"}
    assert fired(CspDataSchemeCheck(), with_headers(obs(), **tight)) == []


def test_malformed_permissions_policy():
    broken = {"permissions-policy": "camera microphone=()"}
    assert fired(MalformedPermissionsPolicyCheck(), with_headers(obs(), **broken))


def test_charset_mismatch():
    body = '<html><head><meta charset="iso-8859-1"></head></html>'
    observation = make_observation(url="https://example.com/", body=body, headers=TEXT)
    assert fired(CharsetMismatchCheck(), observation)


# -- cookies / cache -------------------------------------------------------- #

def test_long_lived_session_cookie():
    observation = make_observation(set_cookies=("sid=abc; Max-Age=99999999; Path=/",))
    assert fired(LongLivedSessionCookieCheck(), observation)


def test_cookie_without_path():
    observation = make_observation(set_cookies=("theme=dark",))
    assert fired(CookieWithoutPathCheck(), observation)


def test_csrf_cookie_without_samesite():
    observation = make_observation(set_cookies=("csrf_token=abc; Path=/",))
    assert fired(CsrfCookieWithoutSameSiteCheck(), observation)


def test_set_cookie_on_public_cache():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "cache-control": "public, max-age=60"},
                                         set_cookies=("sid=abc",))
    assert fired(PublicCachedSetCookieCheck(), observation)


def test_expires_conflict():
    observation = obs()
    observation.snapshot = make_snapshot(headers={
        **TEXT, "cache-control": "max-age=3600", "expires": "Thu, 01 Jan 1970 00:00:00 GMT"})
    assert fired(CacheAgeConflictCheck(), observation)


def test_connect_in_allow():
    assert fired(ConnectMethodCheck(), with_headers(obs(), allow="GET, CONNECT"))


# -- cors / redirect -------------------------------------------------------- #

def test_wildcard_cors_with_credentials():
    observation = obs()
    observation.snapshot = make_snapshot(headers={
        **TEXT, "access-control-allow-origin": "*", "access-control-allow-credentials": "true"})
    assert fired(WildcardCorsWithCredentialsCheck(), observation)


def test_plaintext_origin_on_https():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "access-control-allow-origin": "http://a.test"})
    assert fired(SchemeMismatchCorsCheck(), observation)


def test_data_uri_redirect():
    router = FakeTransport(lambda url, kw: make_snapshot(url=url, status=302,
                                                         headers={"location": "data:text/html,x"}))
    ctx = context("https://example.com/go?next=/home", router)
    assert fired(DataUriRedirectCheck(), obs("https://example.com/go?next=/home"), ctx)


# -- disclosure / api ------------------------------------------------------- #

def test_email_in_comment():
    observation = make_observation(comments=("contact admin@example.com",))
    assert fired(EmailInCommentCheck(), observation)


def test_debug_token_header():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "x-debug-token": "abc123"})
    assert fired(DebugTokenHeaderCheck(), observation)


def test_security_txt_without_contact():
    router = FakeTransport(lambda url, kw: make_snapshot(url=url, body="Expires: 2030-01-01",
                                                         headers={"content-type": "text/plain"}))
    assert fired(SecurityTxtWithoutContactCheck(), Target.parse("https://example.com/"),
                 context("https://example.com/", router))


def test_spec_listing_internal_paths():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body='{"paths":{"/internal/debug":{}}}', headers={"content-type": "application/json"}))
    assert fired(SpecListsInternalPathsCheck(), Target.parse("https://example.com/"),
                 context("https://example.com/", router))


def test_jsonp_callback_reflected():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body="lhprobe({\"ok\":true})", headers={"content-type": "application/javascript"}))
    ctx = context("https://example.com/api?callback=x", router)
    assert fired(JsonpCallbackCheck(), obs("https://example.com/api?callback=x"), ctx)


def test_graphql_type_meta_allowed():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body='{"data":{"__type":{"name":"Query"}}}',
        headers={"content-type": "application/json"}))
    assert fired(TypeMetaAllowedCheck(), Target.parse("https://example.com/"),
                 context("https://example.com/", router))


def test_token_in_get_form():
    form = Form(action="/search", method="get", fields=(Field("csrf_token"),))
    assert fired(TokenInGetFormCheck(), obs(forms=(form,)))


def test_token_in_localstorage():
    observation = obs(inline_js=("localStorage.setItem('auth_token', t);",))
    assert fired(TokenInLocalStorageCheck(), observation)


def test_secrets_in_window_global():
    observation = obs(inline_js=('window.__ENV__ = {"apiKey": "x", "secret": "y"};',))
    assert fired(SecretsInWindowGlobalCheck(), observation)


def test_powered_by_version():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "x-powered-by": "Express/4.18.2"})
    assert fired(PoweredByVersionCheck(), observation)


def test_certificate_expiry_skips_plain_http():
    assert fired(CertificateExpiryCheck(), Target.parse("http://example.com/"),
                 context("http://example.com/")) == []
