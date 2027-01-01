"""LH-XSS-002: a reflection is only an XSS once the context parses it."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.xsscontext import ExecutableReflectionCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

HOME = "https://shop.example.com"


def observation(url: str, body: str) -> Observation:
    target = Target.parse(HOME)
    snap = make_snapshot(url=url, body=body,
                         headers={"Content-Type": "text/html; charset=utf-8"})
    return Observation(url=url, snapshot=snap)


def scan(body: str, handler=None):
    target = Target.parse(HOME)
    url = HOME + "/page?q=1"
    ctx = CheckContext(
        ScanConfig(targets=[HOME], rate=0),
        FakeTransport(handler or (lambda u, kw: None)),  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )
    return run(ExecutableReflectionCheck().run(ctx, observation(url, body)))


def reflect_as(template: str):
    """Serve whatever the check sent, wrapped in the page body."""

    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("q") or [""])[0]
        return make_snapshot(url=url, body=template.format(value),
                             headers={"Content-Type": "text/html; charset=utf-8"})

    return handler


def test_markup_in_a_text_position_is_high():
    findings = scan("<html><body><p>hello x</p></body></html>",
                    reflect_as("<html><body><p>hello {}</p></body></html>"))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.CONFIRMED
    assert "markup" in finding.title


def test_an_escaped_sink_reports_nothing():
    findings = scan("<html><body><p>hello x</p></body></html>",
                    reflect_as("<html><body><p>hello &lt;b&gt;</p></body></html>"))
    assert findings == []


def test_an_attribute_breakout_is_reported():
    findings = scan("<html><body>x</body></html>",
                    reflect_as('<html><body><input value="{}"></body></html>'))
    assert any("attribute" in f.title for f in findings), [f.title for f in findings]


def test_a_quoted_attribute_without_a_breakout_stays_silent():
    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("q") or [""])[0]
        # The sink strips the quote the payload needed to escape.
        safe = value.replace(chr(34), "")
        return make_snapshot(url=url,
                             body='<html><body><input value="' + safe + '"></body></html>',
                             headers={"Content-Type": "text/html; charset=utf-8"})

    assert scan("<html><body>x</body></html>", handler) == []


def test_a_json_page_is_not_probed():
    findings = run(ExecutableReflectionCheck().run(
        CheckContext(ScanConfig(targets=[HOME], rate=0),
                     FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                     Target.parse(HOME), Scope.from_target(Target.parse(HOME))),
        observation(HOME + "/api?q=1", '{"echo": "x"}'),
    ))
    assert findings == []


def test_the_finding_names_the_context_and_the_payload():
    findings = scan("<html><body><p>hello x</p></body></html>",
                    reflect_as("<html><body><p>hello {}</p></body></html>"))
    meta = findings[0].meta
    assert meta.get("context") == "markup"
    assert meta.get("payload", "").startswith("<lh")
