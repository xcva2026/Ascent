"""postMessage: a public listener with no origin check is the finding."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.postmessage import PostMessageOriginCheck, unguarded
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"
UNGATED = ("window.addEventListener(\"message\", function (e) { el.innerHTML = e.data; });")
GATED = ("window.addEventListener(\"message\", function (e) {"
         " if (e.origin !== \"https://ok.example\") return; el.textContent = e.data; });")


def test_the_check_declares_its_identity() -> None:
    assert PostMessageOriginCheck.meta.id == "LH-PROTO-001"
    assert PostMessageOriginCheck.meta.severity is Severity.MEDIUM


def test_a_listener_without_an_origin_check_is_unguarded() -> None:
    found = unguarded(UNGATED)
    assert found is not None
    label, snippet = found
    assert label == "addEventListener"
    assert "innerHTML" in snippet


def test_a_listener_that_compares_origin_is_not_reported() -> None:
    assert unguarded(GATED) is None


def test_the_onmessage_property_is_a_listener_too() -> None:
    found = unguarded("el.onmessage = function (ev) { do(ev.data); };")
    assert found is not None and found[0] == "onmessage"


def test_a_script_without_a_listener_is_silent() -> None:
    assert unguarded("var x = 1; el.textContent = x;") is None


def scan(scripts):
    url = SITE + "/page"
    observation = Observation(
        url=url,
        snapshot=make_snapshot(url=url, body="<html><body>x</body></html>",
                               headers={"Content-Type": "text/html"}),
        inline_js=tuple(scripts),
    )
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(PostMessageOriginCheck().run(ctx, observation))


def test_the_check_reports_one_finding_per_page() -> None:
    findings = scan([UNGATED, UNGATED])
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.FIRM
    assert findings[0].meta.get("listener") == "addEventListener"


def test_a_guarded_listener_on_the_page_reports_nothing() -> None:
    assert scan([GATED]) == []


def test_a_page_without_scripts_reports_nothing() -> None:
    assert scan([]) == []
