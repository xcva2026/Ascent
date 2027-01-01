"""Race conditions: the count of accepted responses is the evidence."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.race import CONCURRENCY, RaceConditionCheck, accepted
from lowhunt.config import ScanConfig
from lowhunt.crawl import parse_page
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://shop.example.com"
FORM = ('<html><body><form method="post" action="/redeem">'
        '<input name="code" value="X1"></form></body></html>')


def test_the_check_declares_its_identity() -> None:
    assert RaceConditionCheck.meta.id == "LH-RACE-001"
    assert RaceConditionCheck.meta.severity is Severity.MEDIUM


def test_accepted_recognises_the_usual_wordings() -> None:
    assert accepted("success: redeemed")
    assert accepted("OK")
    assert not accepted("already redeemed")
    assert not accepted("<html><body>error</body></html>")


def page() -> Observation:
    url = SITE + "/redeem-page"
    return Observation(url=url,
                       snapshot=make_snapshot(url=url, body=FORM,
                                              headers={"Content-Type": "text/html"}),
                       forms=tuple(parse_page(FORM, url).forms))


def scan(handler):
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(RaceConditionCheck().run(ctx, page()))


def racy(url, kwargs):
    """No lock: every request is accepted."""
    return make_snapshot(url=url, body="<html><body>success: redeemed</body></html>",
                         headers={"Content-Type": "text/html"})


def atomic(url, kwargs):
    """A conditional write: only the first request wins."""
    state = atomic.state
    if state["used"]:
        return make_snapshot(url=url, body="<html><body>already redeemed</body></html>",
                             headers={"Content-Type": "text/html"})
    state["used"] = True
    return make_snapshot(url=url, body="<html><body>success: redeemed</body></html>",
                         headers={"Content-Type": "text/html"})


atomic.state = {"used": False}


def test_an_endpoint_that_accepts_everything_reports_a_race() -> None:
    findings = scan(racy)
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.FIRM
    assert findings[0].meta.get("accepted") == CONCURRENCY
    assert findings[0].meta.get("attempts") == CONCURRENCY


def test_an_atomic_endpoint_is_silent() -> None:
    atomic.state = {"used": False}
    assert scan(atomic) == []


def test_a_page_without_a_post_form_is_not_probed() -> None:
    url = SITE + "/plain"
    observation = Observation(url=url, snapshot=make_snapshot(
        url=url, body="<html><body>ok</body></html>",
        headers={"Content-Type": "text/html"}))
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(RaceConditionCheck().run(ctx, observation)) == []


def test_a_single_acceptance_is_the_design_working() -> None:
    calls = {"n": 0}

    def once(url, kwargs):
        calls["n"] += 1
        body = ("success" if calls["n"] == 1 else "already redeemed")
        return make_snapshot(url=url, body="<html><body>" + body + "</body></html>",
                             headers={"Content-Type": "text/html"})

    assert scan(once) == []
