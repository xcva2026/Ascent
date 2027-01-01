"""XPath injection: the engine refusal is the evidence."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.xpath import XPathInjectionCheck, signature
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"
ERROR = "<pre>lxml.etree.XPathEvalError: Invalid expression</pre>"


def test_the_check_declares_its_identity() -> None:
    assert XPathInjectionCheck.meta.id == "LH-XPT-001"
    assert XPathInjectionCheck.meta.severity is Severity.HIGH


def test_the_signature_needs_the_engine_error() -> None:
    assert signature("XPathEvalError: Invalid expression") is not None
    assert signature("javax.xml.xpath.XPathExpressionException") is not None
    assert signature("<html><body>no xml here</body></html>") is None


def scan(body: str, handler):
    target = Target.parse(SITE)
    url = SITE + "/lookup?q=1"
    snap = make_snapshot(url=url, body=body,
                         headers={"Content-Type": "text/html; charset=utf-8"})
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(XPathInjectionCheck().run(ctx, Observation(url=url, snapshot=snap)))


def test_the_engine_error_after_a_payload_is_high() -> None:
    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("q") or [""])[0]
        if chr(39) in value or "]" in value:
            return make_snapshot(url=url, status=500, body=ERROR,
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="<html><body>ok</body></html>",
                             headers={"Content-Type": "text/html"})

    findings = scan("<html><body>ok</body></html>", handler)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED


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
