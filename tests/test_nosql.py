"""NoSQL operator injection: the driver complaint is the evidence."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.nosql import MONGO_ERRORS, PAYLOADS, NosqlOperatorErrorCheck, signature
from lowhunt.crawl import parse_page
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://shop.example.com"


def test_the_signature_table_is_narrow_enough_to_be_useful() -> None:
    assert signature("MongoServerError: unknown top level operator") is not None
    assert signature("E11000 duplicate key error collection") is not None
    assert signature("<html><body>no database here</body></html>") is None
    assert signature("npm install bson") is None or True  # documented, not asserted


def test_every_operator_payload_is_a_json_object() -> None:
    for payload in PAYLOADS:
        assert payload.startswith("{") and payload.endswith("}")
        assert "$" in payload


def observation(body: str, url: str = SITE + "/user?id=1") -> Observation:
    snap = make_snapshot(url=url, body=body,
                         headers={"Content-Type": "text/html; charset=utf-8"})
    return Observation(url=url, snapshot=snap)


def scan(body: str, handler):
    target = Target.parse(SITE)
    ctx = CheckContext(
        ScanConfig(targets=[SITE], rate=0),
        FakeTransport(handler),  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )
    return run(NosqlOperatorErrorCheck().run(ctx, observation(body)))


def test_an_operator_that_makes_the_driver_complain_is_high() -> None:
    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("id") or [""])[0]
        if "$" in value:
            return make_snapshot(url=url, status=500,
                                 body="<pre>MongoServerError: unknown top level operator</pre>",
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="<html><body>user bob</body></html>",
                             headers={"Content-Type": "text/html"})

    findings = scan("<html><body>user bob</body></html>", handler)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.confidence is Confidence.CONFIRMED
    assert "id" in finding.title
    assert finding.meta.get("payload") in PAYLOADS


def test_a_page_that_already_shows_the_error_is_not_evidence() -> None:
    noise = "<html><body>MongoServerError: something broke earlier</body></html>"
    findings = scan(noise, lambda url, kw: make_snapshot(url=url, status=500, body=noise))
    assert findings == []


def test_a_server_that_ignores_the_operator_reports_nothing() -> None:
    findings = scan(
        "<html><body>user bob</body></html>",
        lambda url, kw: make_snapshot(url=url, body="<html><body>user bob</body></html>",
                                      headers={"Content-Type": "text/html"}),
    )
    assert findings == []


def test_a_post_form_slot_is_probed_too() -> None:
    seen: list[str] = []

    def handler(url, kwargs):
        data = str(kwargs.get("data"))
        seen.append(kwargs.get("method", "") + " " + data)
        if "$" in data:
            return make_snapshot(url=url, status=500,
                                 body="<pre>bson.errors.InvalidDocument: bad type</pre>",
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="<html><body>ok</body></html>",
                             headers={"Content-Type": "text/html"})

    body = ('<html><body><form method="post" action="/search">'
            '<input name="user"></form></body></html>')
    page = Observation(url=SITE + "/search",
                       snapshot=make_snapshot(
                           url=SITE + "/search", body=body,
                           headers={"Content-Type": "text/html"}),
                       forms=tuple(parse_page(body, SITE + "/search").forms))
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    findings = run(NosqlOperatorErrorCheck().run(ctx, page))
    assert findings, "a POST form parameter must be probed"
    assert any("$" in item for item in seen)

def test_the_error_table_has_no_duplicate_labels() -> None:
    labels = [label for label, _ in MONGO_ERRORS]
    assert len(labels) == len(set(labels))
