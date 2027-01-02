"""Tests for the second wave: headers, CORS null, redirect schemes, TLS policy.

Every check here earns its place by being narrow, so each test states the exact
shape it must fire on and, where a false positive is plausible, the shape it must
ignore.
"""

from __future__ import annotations

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.extras import (
    DangerousRedirectSchemeCheck,
    EvalInInlineScriptCheck,
    FormPostsToPlaintextCheck,
    FrameworkVersionHeaderCheck,
    GraphQLOverGetCheck,
    InvalidFrameOptionsCheck,
    MissingCharsetCheck,
    NullOriginCorsCheck,
    PasswordPageCacheableCheck,
    PermissiveFeaturePolicyCheck,
    ReportOnlyCspCheck,
    StackTraceInApiCheck,
)
from lowhunt.checks.hardening import (
    GraphQLFieldSuggestionCheck,
    WeakCipherCheck,
    WeakProtocolCheck,
    cert_key_is_weak,
    cipher_is_weak,
    protocol_is_weak,
)
from lowhunt.config import ScanConfig
from lowhunt.models import Field, Form, Target
from lowhunt.scope import Scope

TEXT = {"content-type": "text/html; charset=utf-8"}


def context(target: str = "https://example.com/", transport=None) -> CheckContext:
    parsed = Target.parse(target)
    return CheckContext(ScanConfig(targets=[target], rate=0), transport, parsed, Scope.from_target(parsed))


def obs(url: str = "https://example.com/", body: str = "<html><body>x</body></html>", **kw):
    return make_observation(url=url, body=body, headers=TEXT, **kw)


def findings(check, observation, ctx=None):
    return run(check.run(ctx or context(), observation))


# -- HDR-013 ---------------------------------------------------------------- #

def test_report_only_csp_is_reported():
    observation = obs()
    headers = dict(TEXT)
    headers["content-security-policy-report-only"] = "default-src 'self'"
    observation.snapshot = make_snapshot(headers=headers)
    assert findings(ReportOnlyCspCheck(), observation)


def test_enforcing_csp_is_clean():
    observation = obs()
    observation.snapshot = make_snapshot(headers=dict(
        TEXT,
        **{"content-security-policy": "default-src 'self'",
           "content-security-policy-report-only": "default-src 'self'"},
    ))
    assert findings(ReportOnlyCspCheck(), observation) == []


# -- HDR-014 ---------------------------------------------------------------- #

def test_allow_from_is_invalid():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "x-frame-options": "ALLOW-FROM https://a"})
    assert findings(InvalidFrameOptionsCheck(), observation)


def test_deny_is_clean():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "x-frame-options": "DENY"})
    assert findings(InvalidFrameOptionsCheck(), observation) == []


# -- HDR-015 / HDR-016 ------------------------------------------------------ #

def test_missing_charset_is_info():
    observation = obs()
    observation.snapshot = make_snapshot(headers={"content-type": "text/html"}, body=b"<html>x</html>")
    assert findings(MissingCharsetCheck(), observation)


def test_charset_present_is_clean():
    assert findings(MissingCharsetCheck(), obs()) == []


def test_permissions_policy_star_is_flagged():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "permissions-policy": "camera=*, microphone=()"})
    assert findings(PermissiveFeaturePolicyCheck(), observation)


def test_permissions_policy_self_is_clean():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "permissions-policy": "camera=(self)"})
    assert findings(PermissiveFeaturePolicyCheck(), observation) == []


# -- COR-003 ---------------------------------------------------------------- #

def test_null_origin_with_credentials_is_medium():
    observation = obs()
    observation.snapshot = make_snapshot(headers={
        **TEXT, "access-control-allow-origin": "null",
        "access-control-allow-credentials": "true",
    })
    found = findings(NullOriginCorsCheck(), observation)
    assert found and found[0].severity.name == "MEDIUM"


def test_null_origin_without_credentials_is_ignored():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "access-control-allow-origin": "null"})
    assert findings(NullOriginCorsCheck(), observation) == []


# -- RDR-003 ---------------------------------------------------------------- #

def test_javascript_redirect_is_reported():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, status=302, headers={"location": "javascript:alert(1)"}))
    ctx = context("https://example.com/go?next=/home", router)
    found = findings(DangerousRedirectSchemeCheck(),
                     obs("https://example.com/go?next=/home"), ctx)
    assert found and found[0].severity.name == "MEDIUM"


def test_plain_redirect_is_clean():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, status=302, headers={"location": "/login"}))
    ctx = context("https://example.com/go?next=/home", router)
    assert findings(DangerousRedirectSchemeCheck(),
                    obs("https://example.com/go?next=/home"), ctx) == []


# -- INF-012 / INF-013 ------------------------------------------------------ #

def test_stack_trace_in_json_is_reported():
    body = '{"error": "Traceback (most recent call last): File x"}'
    observation = make_observation(url="https://example.com/api", body=body,
                                   headers={"content-type": "application/json"})
    assert findings(StackTraceInApiCheck(), observation)


def test_stack_trace_in_html_is_left_to_other_check():
    body = "<html>Traceback (most recent call last)</html>"
    assert findings(StackTraceInApiCheck(), obs(body=body)) == []


def test_version_header_is_info():
    observation = obs()
    observation.snapshot = make_snapshot(headers={**TEXT, "x-aspnet-version": "4.0.30319"})
    found = findings(FrameworkVersionHeaderCheck(), observation)
    assert found and found[0].severity.name == "INFO"


# -- CAC-004 ---------------------------------------------------------------- #

def test_password_page_without_no_store_is_flagged():
    form = Form(action="/login", method="post", fields=(Field("password", type="password"),))
    observation = obs(forms=(form,))
    observation.snapshot = make_snapshot(headers={**TEXT, "cache-control": "public, max-age=60"})
    assert findings(PasswordPageCacheableCheck(), observation)


def test_password_page_with_no_store_is_clean():
    form = Form(action="/login", method="post", fields=(Field("password", type="password"),))
    observation = obs(forms=(form,))
    observation.snapshot = make_snapshot(headers={**TEXT, "cache-control": "no-store"})
    assert findings(PasswordPageCacheableCheck(), observation) == []


# -- GQL-002 / GQL-003 ------------------------------------------------------ #

def test_graphql_get_is_medium():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body='{"data":{"__typename":"Query"}}', headers={"content-type": "application/json"}))
    found = findings(GraphQLOverGetCheck(), Target.parse("https://example.com/"),
                     context("https://example.com/", router))
    assert found and found[0].severity.name == "MEDIUM"


def test_post_only_graphql_is_clean():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, status=405, body="method not allowed", headers={"content-type": "text/plain"}))
    assert findings(GraphQLOverGetCheck(), Target.parse("https://example.com/"),
                    context("https://example.com/", router)) == []


def test_field_suggestion_is_info():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body='{"errors":[{"message":"Cannot query field nosuchfield. Did you mean id?"}]}',
        headers={"content-type": "application/json"}))
    found = findings(GraphQLFieldSuggestionCheck(), Target.parse("https://example.com/"),
                     context("https://example.com/", router))
    assert found and found[0].severity.name == "INFO"


# -- JSC-001 / MIX-002 ------------------------------------------------------ #

def test_eval_in_inline_script_is_flagged():
    observation = obs(inline_js=("var x = eval(userInput);",))
    assert findings(EvalInInlineScriptCheck(), observation)


def test_plain_inline_script_is_clean():
    assert findings(EvalInInlineScriptCheck(), obs(inline_js=("var x = 1;",))) == []


def test_form_to_http_on_https_is_flagged():
    form = Form(action="http://example.com/login", method="post", fields=(Field("user"),))
    assert findings(FormPostsToPlaintextCheck(), obs(forms=(form,)))


def test_form_to_https_is_clean():
    form = Form(action="https://example.com/login", method="post", fields=(Field("user"),))
    assert findings(FormPostsToPlaintextCheck(), obs(forms=(form,))) == []


# -- TLS-003 / TLS-004 ------------------------------------------------------ #

def test_tls_classifiers():
    assert protocol_is_weak("TLSv1")
    assert not protocol_is_weak("TLSv1.3")
    assert cipher_is_weak("TLS_RSA_WITH_3DES_EDE_CBC_SHA")
    assert cipher_is_weak("ECDHE-RSA-RC4-SHA")
    assert not cipher_is_weak("TLS_AES_256_GCM_SHA384")


def test_tls_checks_skip_plain_http():
    ctx = context("http://example.com/")
    target = Target.parse("http://example.com/")
    assert run(WeakProtocolCheck().run(ctx, target)) == []
    assert run(WeakCipherCheck().run(ctx, target)) == []


def test_cert_key_classifier():
    assert cert_key_is_weak(1024, "sha256", "RSAPublicKey")
    assert cert_key_is_weak(2048, "sha1", "RSAPublicKey")
    assert cert_key_is_weak(192, "sha256", "EllipticCurvePublicKey")
    assert not cert_key_is_weak(2048, "sha256", "RSAPublicKey")
    assert not cert_key_is_weak(256, "sha256", "EllipticCurvePublicKey")
    assert not cert_key_is_weak(None, "", "")
    from lowhunt.checks.hardening import WeakCertificateKeyCheck

    assert WeakCertificateKeyCheck.meta.id == "LH-TLS-006"
