"""DOM XSS: a source and a sink close together, and honest wording about it."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.domxss import DomXssSinkCheck, pair
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"


def test_the_check_declares_its_identity() -> None:
    assert DomXssSinkCheck.meta.id == "LH-DOMX-001"
    assert DomXssSinkCheck.meta.severity is Severity.MEDIUM


def test_an_inline_assignment_is_a_pair() -> None:
    found = pair("document.getElementById(\"x\").innerHTML = location.hash.slice(1);")
    assert found is not None
    source, sink, snippet = found
    assert source == "location"
    assert sink == "innerHTML"
    assert "location.hash" in snippet


def test_a_tainted_variable_is_a_pair_too() -> None:
    found = pair("var h = location.hash; document.body.innerHTML = h;")
    assert found is not None


def test_a_sink_without_a_source_is_not_a_pair() -> None:
    assert pair("el.innerHTML = safeValue;") is None
    assert pair("el.textContent = location.hash;") is None


def test_document_write_and_eval_are_sinks() -> None:
    assert pair("document.write(document.referrer)") is not None
    assert pair("eval(location.search)") is not None


def scan(scripts, body: str = "<html><body>x</body></html>"):
    url = SITE + "/page"
    observation = Observation(
        url=url,
        snapshot=make_snapshot(url=url, body=body,
                               headers={"Content-Type": "text/html"}),
        inline_js=tuple(scripts),
    )
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(DomXssSinkCheck().run(ctx, observation))


def test_the_check_reports_one_candidate_per_sink() -> None:
    findings = scan(["el.innerHTML = location.hash;", "box.innerHTML = location.search;"])
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.FIRM
    assert "candidate" in findings[0].title
    assert findings[0].meta.get("sink") == "innerHTML"


def test_a_page_without_scripts_reports_nothing() -> None:
    assert scan([]) == []


def test_a_safe_script_reports_nothing() -> None:
    assert scan(["var a = 1; el.textContent = a;"]) == []
