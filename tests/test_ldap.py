"""LDAP injection: the library complaint is the evidence."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.ldap import LdapInjectionCheck, signature
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"
ERROR = "<pre>javax.naming.NamingException: [LDAP: error code 87]</pre>"


def test_the_check_declares_its_identity() -> None:
    assert LdapInjectionCheck.meta.id == "LH-LDAP-001"
    assert LdapInjectionCheck.meta.severity is Severity.HIGH


def test_the_signature_needs_the_library_error() -> None:
    assert signature("javax.naming.NamingException: bad filter") is not None
    assert signature("[LDAP: error code 87 - invalid filter]") is not None
    assert signature("<html><body>no directory here</body></html>") is None


def scan(body: str, handler):
    target = Target.parse(SITE)
    url = SITE + "/lookup?q=1"
    snap = make_snapshot(url=url, body=body,
                         headers={"Content-Type": "text/html; charset=utf-8"})
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(LdapInjectionCheck().run(ctx, Observation(url=url, snapshot=snap)))


def test_the_library_error_after_a_payload_is_high() -> None:
    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("q") or [""])[0]
        if any(token in value for token in ("*", "(", ")")):
            return make_snapshot(url=url, status=500, body=ERROR,
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="<html><body>ok</body></html>",
                             headers={"Content-Type": "text/html"})

    findings = scan("<html><body>ok</body></html>", handler)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "q" in findings[0].title


def test_a_baseline_that_already_shows_the_error_is_not_evidence() -> None:
    findings = scan(ERROR, lambda url, kw: make_snapshot(url=url, status=500, body=ERROR))
    assert findings == []


def test_a_sink_that_ignores_the_payload_reports_nothing() -> None:
    findings = scan(
        "<html><body>ok</body></html>",
        lambda url, kw: make_snapshot(url=url, body="<html><body>ok</body></html>",
                                      headers={"Content-Type": "text/html"}),
    )
    assert findings == []
