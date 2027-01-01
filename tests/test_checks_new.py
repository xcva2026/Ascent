"""The breadth pass: forms, SRI, API docs, JWTs, email auth, cache deception."""

from __future__ import annotations

import base64
import json
from typing import Any

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.apidocs import ApiDocsExposureCheck
from lowhunt.checks.base import CheckContext
from lowhunt.checks.cachedos import CacheDeceptionCheck
from lowhunt.checks.emailsec import EmailAuthenticationCheck
from lowhunt.checks.forms import CredentialsViaGetCheck, ForeignCredentialActionCheck
from lowhunt.checks.sri import SubresourceIntegrityCheck
from lowhunt.checks.tokens import CredentialInUrlCheck, JwtWeaknessCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Field, Form, Severity, Target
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


def findings(check, ctx, observation):
    return run(check.run(ctx, observation))


def password_form(action: str, method: str = "post", name: str = "password") -> Form:
    return Form(action=action, method=method,
                fields=(Field("username"), Field(name, type="password")))


# --------------------------------------------------------------------------- #
# Forms
# --------------------------------------------------------------------------- #


def test_password_submitted_via_get_is_medium():
    ctx = make_ctx()
    obs = make_observation(
        url="https://example.com/login",
        forms=(password_form("https://example.com/login", method="get"),),
        headers={"content-type": "text/html"},
    )
    out = findings(CredentialsViaGetCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.MEDIUM
    assert "GET" in out[0].summary


def test_password_posted_over_http_is_flagged():
    ctx = make_ctx()
    obs = make_observation(
        forms=(password_form("http://example.com/login", method="post"),),
        headers={"content-type": "text/html"},
    )
    out = findings(CredentialsViaGetCheck(), ctx, obs)
    assert out
    assert "plaintext" in out[0].summary


def test_https_post_form_is_clean():
    ctx = make_ctx()
    obs = make_observation(
        forms=(password_form("https://example.com/login", method="post"),),
        headers={"content-type": "text/html"},
    )
    assert findings(CredentialsViaGetCheck(), ctx, obs) == []


def test_get_form_without_password_is_not_flagged():
    ctx = make_ctx()
    form = Form(action="/search", method="get", fields=(Field("q"),))
    obs = make_observation(forms=(form,), headers={"content-type": "text/html"})
    assert findings(CredentialsViaGetCheck(), ctx, obs) == []


def test_credential_form_pointing_offsite():
    ctx = make_ctx()
    obs = make_observation(
        forms=(password_form("https://skimmer.example.net/collect"),),
        headers={"content-type": "text/html"},
    )
    out = findings(ForeignCredentialActionCheck(), ctx, obs)
    assert out
    assert out[0].confidence.name == "TENTATIVE"
    assert "skimmer.example.net" in out[0].summary


def test_credential_form_on_same_site_is_clean():
    ctx = make_ctx()
    obs = make_observation(
        forms=(password_form("https://api.example.com/login"),),
        headers={"content-type": "text/html"},
    )
    assert findings(ForeignCredentialActionCheck(), ctx, obs) == []


def test_non_credential_form_to_third_party_is_ignored():
    ctx = make_ctx()
    form = Form(action="https://payments.example.net/pay", method="post",
                fields=(Field("amount"),))
    obs = make_observation(forms=(form,), headers={"content-type": "text/html"})
    assert findings(ForeignCredentialActionCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# Subresource integrity
# --------------------------------------------------------------------------- #


def test_third_party_script_without_integrity():
    ctx = make_ctx()
    body = '<html><head><script src="https://cdn.other.test/a.js"></script></head></html>'
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    out = findings(SubresourceIntegrityCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.LOW


def test_third_party_script_with_integrity_is_clean():
    ctx = make_ctx()
    body = ('<html><script src="https://cdn.other.test/a.js" '
            'integrity="sha384-abc" crossorigin="anonymous"></script></html>')
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    assert findings(SubresourceIntegrityCheck(), ctx, obs) == []


def test_same_origin_script_is_not_flagged():
    ctx = make_ctx()
    body = '<html><script src="/static/app.js"></script></html>'
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    assert findings(SubresourceIntegrityCheck(), ctx, obs) == []


def test_third_party_stylesheet_without_integrity():
    ctx = make_ctx()
    body = '<html><link rel="stylesheet" href="https://fonts.other.test/x.css"></html>'
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    assert findings(SubresourceIntegrityCheck(), ctx, obs)


def test_non_stylesheet_link_is_ignored():
    ctx = make_ctx()
    body = '<html><link rel="preconnect" href="https://other.test"></html>'
    obs = make_observation(headers={"content-type": "text/html"}, body=body)
    assert findings(SubresourceIntegrityCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# API docs
# --------------------------------------------------------------------------- #


def test_openapi_document_detected():
    payload = json.dumps({"openapi": "3.0.0", "paths": {"/a": {}, "/b": {}, "/c": {}}})

    def handler(url: str, kw: dict[str, Any]):
        if url.endswith("/openapi.json"):
            return make_snapshot(url=url, status=200,
                                 headers={"content-type": "application/json"},
                                 body=payload)
        return make_snapshot(url=url, status=404, body=b"")

    ctx = make_ctx(handler)
    out = run(ApiDocsExposureCheck().run(ctx, ctx.target))
    assert out
    assert "3 path(s)" in out[0].summary
    assert out[0].confidence.name == "CONFIRMED"


def test_plain_200_docs_route_is_not_a_finding():
    """`/docs` returning a marketing page must not be reported as Swagger."""

    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "text/html"},
                             body="<html><body>Documentation portal</body></html>")

    ctx = make_ctx(handler)
    assert run(ApiDocsExposureCheck().run(ctx, ctx.target)) == []


def test_all_docs_paths_404_produces_nothing():
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=404, body=b""))
    assert run(ApiDocsExposureCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# Tokens
# --------------------------------------------------------------------------- #


def _b64(payload: dict) -> str:
    raw = json.dumps(payload).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def test_jwt_with_alg_none_is_reported():
    token = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': '1'})}."
    ctx = make_ctx()
    obs = make_observation(
        headers={"content-type": "application/json"},
        body=json.dumps({"token": token}),
    )
    out = findings(JwtWeaknessCheck(), ctx, obs)
    assert out
    assert any("none" in p for f in out for p in f.evidence.matched)


def test_jwt_without_exp_is_reported():
    token = f"{_b64({'alg': 'HS256'})}.{_b64({'sub': '1'})}.c2ln"
    ctx = make_ctx()
    obs = make_observation(
        headers={"content-type": "application/json"},
        body=json.dumps({"token": token}),
    )
    out = findings(JwtWeaknessCheck(), ctx, obs)
    assert out
    assert any("exp" in p for f in out for p in f.evidence.matched)


def test_healthy_jwt_is_clean():
    token = f"{_b64({'alg': 'RS256'})}.{_b64({'sub': '1', 'exp': 1900000000})}.c2ln"
    ctx = make_ctx()
    obs = make_observation(
        headers={"content-type": "application/json"},
        body=json.dumps({"token": token}),
    )
    assert findings(JwtWeaknessCheck(), ctx, obs) == []


def test_malformed_jwt_is_ignored():
    ctx = make_ctx()
    obs = make_observation(
        headers={"content-type": "application/json"},
        body='{"token": "eyJhbGciOiJIUzI1NiJ9.not.base64!"}',
    )
    assert findings(JwtWeaknessCheck(), ctx, obs) == []


def test_credential_parameter_in_url():
    ctx = make_ctx()
    obs = make_observation(url="https://example.com/reset?token=abc123&user=7",
                           headers={"content-type": "text/html"})
    out = findings(CredentialInUrlCheck(), ctx, obs)
    assert out
    assert "token" in out[0].summary


def test_benign_parameter_is_ignored():
    ctx = make_ctx()
    obs = make_observation(url="https://example.com/search?q=hello&page=2",
                           headers={"content-type": "text/html"})
    assert findings(CredentialInUrlCheck(), ctx, obs) == []


# --------------------------------------------------------------------------- #
# Email authentication
# --------------------------------------------------------------------------- #


def test_missing_dmarc_is_reported(monkeypatch):
    import lowhunt.checks.emailsec as module

    def fake_query(name: str, *, timeout: float = 1.5, servers=None):
        if name == "example.com":
            return ["v=spf1 include:_spf.example.net -all"]
        return []

    monkeypatch.setattr(module, "query_txt", fake_query)
    ctx = make_ctx()
    out = run(EmailAuthenticationCheck().run(ctx, ctx.target))
    assert out
    assert any(f.meta.get("slot") == "dmarc-missing" for f in out)
    assert any(f.severity is Severity.MEDIUM for f in out)


def test_permissive_spf_is_reported(monkeypatch):
    import lowhunt.checks.emailsec as module

    def fake_query(name: str, *, timeout: float = 1.5, servers=None):
        if name.startswith("_dmarc."):
            return ["v=DMARC1; p=reject; rua=mailto:d@example.com"]
        return ["v=spf1 +all"]

    monkeypatch.setattr(module, "query_txt", fake_query)
    ctx = make_ctx()
    out = run(EmailAuthenticationCheck().run(ctx, ctx.target))
    slots = {f.meta.get("slot") for f in out}
    assert "spf-permissive" in slots


def test_dmarc_p_none_is_reported(monkeypatch):
    import lowhunt.checks.emailsec as module

    def fake_query(name: str, *, timeout: float = 1.5, servers=None):
        if name.startswith("_dmarc."):
            return ["v=DMARC1; p=none"]
        return ["v=spf1 -all"]

    monkeypatch.setattr(module, "query_txt", fake_query)
    ctx = make_ctx()
    slots = {f.meta.get("slot")
             for f in run(EmailAuthenticationCheck().run(ctx, ctx.target))}
    assert "dmarc-none" in slots


def test_healthy_email_posture_is_clean(monkeypatch):
    import lowhunt.checks.emailsec as module

    def fake_query(name: str, *, timeout: float = 1.5, servers=None):
        if name.startswith("_dmarc."):
            return ["v=DMARC1; p=reject; rua=mailto:d@example.com"]
        return ["v=spf1 include:_spf.example.net -all"]

    monkeypatch.setattr(module, "query_txt", fake_query)
    ctx = make_ctx()
    assert run(EmailAuthenticationCheck().run(ctx, ctx.target)) == []


def test_dns_failure_produces_no_finding(monkeypatch):
    """An unreachable resolver must not be reported as a missing record."""
    import lowhunt.checks.emailsec as module

    monkeypatch.setattr(module, "query_txt",
                        lambda name, **kw: [])
    ctx = make_ctx()
    assert run(EmailAuthenticationCheck().run(ctx, ctx.target)) == []


def test_ip_target_skips_email_check():
    ctx = make_ctx(host="127.0.0.1")
    assert run(EmailAuthenticationCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# Cache deception
# --------------------------------------------------------------------------- #

PAGE = "<html><body><h1>Your account</h1><p>Balance: 42</p></body></html>"


def test_static_suffix_serving_dynamic_page_is_flagged():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "text/html"}, body=PAGE)

    ctx = make_ctx(handler)
    obs = make_observation(url="https://example.com/account", body=PAGE,
                           headers={"content-type": "text/html"})
    out = findings(CacheDeceptionCheck(), ctx, obs)
    assert out
    assert out[0].severity is Severity.MEDIUM
    assert ".css" in out[0].url


def test_static_suffix_404_is_clean():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=404, body=b"not found")

    ctx = make_ctx(handler)
    obs = make_observation(url="https://example.com/account", body=PAGE,
                           headers={"content-type": "text/html"})
    assert findings(CacheDeceptionCheck(), ctx, obs) == []


def test_different_content_is_clean():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "text/html"},
                             body="<html><body>totally different</body></html>")

    ctx = make_ctx(handler)
    obs = make_observation(url="https://example.com/account", body=PAGE,
                           headers={"content-type": "text/html"})
    assert findings(CacheDeceptionCheck(), ctx, obs) == []


def test_homepage_is_not_probed():
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=200,
                                                 headers={"content-type": "text/html"},
                                                 body=PAGE))
    obs = make_observation(url="https://example.com/", body=PAGE,
                           headers={"content-type": "text/html"})
    assert findings(CacheDeceptionCheck(), ctx, obs) == []


def test_probe_count_is_capped():
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=200,
                                                 headers={"content-type": "text/html"},
                                                 body=PAGE))
    check = CacheDeceptionCheck()
    for index in range(check.MAX_PROBES + 4):
        run(check.run(ctx, make_observation(url=f"https://example.com/app{index}",
                                            body=PAGE,
                                            headers={"content-type": "text/html"})))
    assert ctx.claims_used("cache-deception.probes") == check.MAX_PROBES
