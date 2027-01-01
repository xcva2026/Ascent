"""Directed payloads: fewer requests on a known stack, and never fewer than the
table when the stack is unknown."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.ssti import PAYLOADS, TemplateInjectionCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Observation, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"


def observation(headers: dict) -> Observation:
    url = SITE + "/greet?name=1"
    snapshot = make_snapshot(url=url, body="<html><body>hello</body></html>",
                             headers=dict({"Content-Type": "text/html"}, **headers))
    return Observation(url=url, snapshot=snapshot)


def probe_count(headers: dict, *, directed: bool) -> tuple[int, list]:
    calls: list[str] = []

    def handler(url, kwargs):
        calls.append(url)
        return make_snapshot(url=url, body="<html><body>hello</body></html>",
                             headers={"Content-Type": "text/html"})

    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0, ai_payloads=directed),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    run(TemplateInjectionCheck().run(ctx, observation(headers)))
    return len(calls), calls


def test_a_known_python_stack_sends_fewer_payloads() -> None:
    plain, _ = probe_count({"Server": "Python/3.10 http.server"}, directed=False)
    directed, _ = probe_count({"Server": "Python/3.10 http.server"}, directed=True)
    assert directed < plain, (directed, plain)
    assert directed >= 1


def test_an_unknown_stack_sends_the_whole_table() -> None:
    plain, _ = probe_count({}, directed=False)
    directed, _ = probe_count({}, directed=True)
    assert directed == plain


def test_the_whole_table_is_still_small_enough_to_be_affordable() -> None:
    assert 3 <= len(PAYLOADS) <= 8
