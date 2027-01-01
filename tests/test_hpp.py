"""Parameter pollution: the check reports which occurrence wins, and nothing more."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.hpp import ParameterPollutionCheck, duplicate
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"


def test_the_check_declares_its_identity() -> None:
    assert ParameterPollutionCheck.meta.id == "LH-HPP-001"
    assert ParameterPollutionCheck.meta.severity is Severity.LOW


def test_duplicate_replaces_the_original_occurrence() -> None:
    once = duplicate(SITE + "/p?q=1&r=2", "q", "A", "B")
    assert once == SITE + "/p?r=2&q=A&q=B"
    assert duplicate(SITE + "/p", "q", "A", "B") == SITE + "/p?q=A&q=B"


def scan(handler, url: str = SITE + "/p?q=1") -> list:
    target = Target.parse(SITE)
    snap = make_snapshot(url=url, body="<html><body>ok</body></html>",
                         headers={"Content-Type": "text/html; charset=utf-8"})
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(ParameterPollutionCheck().run(ctx, Observation(url=url, snapshot=snap)))


def last_wins(url, kwargs):
    values = parse_qs(urlsplit(url).query).get("q") or [""]
    return make_snapshot(url=url, body="<html><body>" + values[-1] + "</body></html>",
                         headers={"Content-Type": "text/html"})


def first_wins(url, kwargs):
    values = parse_qs(urlsplit(url).query).get("q") or [""]
    return make_snapshot(url=url, body="<html><body>" + values[0] + "</body></html>",
                         headers={"Content-Type": "text/html"})


def test_the_last_occurrence_winning_is_reported() -> None:
    findings = scan(last_wins)
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.CONFIRMED
    assert findings[0].meta.get("kept") == "the last"


def test_the_first_occurrence_winning_is_reported_too() -> None:
    findings = scan(first_wins)
    assert findings and findings[0].meta.get("kept") == "the first"


def test_an_application_that_ignores_both_reports_nothing() -> None:
    handler = lambda url, kw: make_snapshot(url=url, body="<html><body>ok</body></html>",
                                            headers={"Content-Type": "text/html"})
    assert scan(handler) == []


def test_a_page_without_parameters_is_not_probed() -> None:
    assert scan(last_wins, url=SITE + "/plain") == []
