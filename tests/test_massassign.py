"""Mass assignment: an echoed field is proof it reached the model, nothing more."""

from __future__ import annotations

import json

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.massassign import PRIVILEGED, MassAssignmentCheck
from lowhunt.config import ScanConfig
from lowhunt.crawl import parse_page
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://api.example.com"
FORM = ('<html><body><form method="post" action="/profile">'
        '<input name="nick"></form></body></html>')


def test_the_check_declares_its_identity() -> None:
    assert MassAssignmentCheck.meta.id == "LH-MASS-001"
    assert MassAssignmentCheck.meta.severity is Severity.MEDIUM
    assert PRIVILEGED and all(len(row) == 2 for row in PRIVILEGED)


def page() -> Observation:
    url = SITE + "/profile"
    return Observation(url=url,
                       snapshot=make_snapshot(url=url, body=FORM,
                                              headers={"Content-Type": "text/html"}),
                       forms=tuple(parse_page(FORM, url).forms))


def scan(handler):
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(MassAssignmentCheck().run(ctx, page()))


def test_a_field_the_endpoint_echoes_back_is_reported_as_firm() -> None:
    def handler(url, kwargs):
        data = kwargs.get("data") or {}
        body = json.dumps({str(k): str(v) for k, v in data.items()})
        return make_snapshot(url=url, body=body,
                             headers={"Content-Type": "application/json"})

    findings = scan(handler)
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].confidence is Confidence.FIRM
    assert "not verified" in findings[0].evidence.note


def test_an_endpoint_that_ignores_unknown_fields_reports_nothing() -> None:
    def handler(url, kwargs):
        data = kwargs.get("data") or {}
        kept = {k: v for k, v in data.items() if k == "nick"}
        return make_snapshot(url=url, body=json.dumps(kept),
                             headers={"Content-Type": "application/json"})

    assert scan(handler) == []


def test_a_get_only_page_is_not_probed() -> None:
    url = SITE + "/search?q=1"
    observation = Observation(url=url, snapshot=make_snapshot(
        url=url, body="<html><body>ok</body></html>",
        headers={"Content-Type": "text/html"}))
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(MassAssignmentCheck().run(ctx, observation)) == []
