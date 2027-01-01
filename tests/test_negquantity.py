"""Negative quantities: accepted into state, not merely ignored."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.negquantity import NegativeQuantityCheck, numeric_fields
from lowhunt.config import ScanConfig
from lowhunt.crawl import parse_page
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://shop.example.com"
FORM = ('<html><body><form method="post" action="/cart">'
        '<input name="qty" value="1"></form></body></html>')


def test_the_check_declares_its_identity() -> None:
    assert NegativeQuantityCheck.meta.id == "LH-BUSL-001"
    assert NegativeQuantityCheck.meta.severity is Severity.MEDIUM


def test_only_money_and_stock_fields_are_considered() -> None:
    assert numeric_fields(["qty", "amount", "total", "seats"]) == [
        "qty", "amount", "total", "seats"]
    assert numeric_fields(["name", "email", "comment"]) == []


def page() -> Observation:
    url = SITE + "/cart"
    return Observation(url=url,
                       snapshot=make_snapshot(url=url, body=FORM,
                                              headers={"Content-Type": "text/html"}),
                       forms=tuple(parse_page(FORM, url).forms))


def scan(handler):
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(NegativeQuantityCheck().run(ctx, page()))


def test_a_negative_value_that_is_echoed_is_reported() -> None:
    def handler(url, kwargs):
        sent = (kwargs.get("data") or {}).get("qty", "1")
        return make_snapshot(url=url,
                             body="<html><body>cart total: " + str(sent) + "</body></html>",
                             headers={"Content-Type": "text/html"})

    findings = scan(handler)
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.FIRM
    assert "qty" in findings[0].title
    assert findings[0].meta.get("field") == "qty"


def test_a_value_the_server_ignores_is_not_a_finding() -> None:
    def handler(url, kwargs):
        return make_snapshot(url=url, body="<html><body>cart ready</body></html>",
                             headers={"Content-Type": "text/html"})

    assert scan(handler) == []


def test_a_rejection_with_a_200_is_not_a_finding() -> None:
    def handler(url, kwargs):
        return make_snapshot(url=url,
                             body="<html><body>qty -1 invalid: must be positive</body></html>",
                             headers={"Content-Type": "text/html"})

    assert scan(handler) == []


def test_a_non_200_is_not_a_finding() -> None:
    def handler(url, kwargs):
        return make_snapshot(url=url, status=422, body="qty -1")

    assert scan(handler) == []


def test_a_page_without_a_post_form_is_not_probed() -> None:
    url = SITE + "/cart"
    observation = Observation(url=url, snapshot=make_snapshot(
        url=url, body="<html><body>ok</body></html>",
        headers={"Content-Type": "text/html"}))
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(NegativeQuantityCheck().run(ctx, observation)) == []
