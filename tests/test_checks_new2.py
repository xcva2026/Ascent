"""Cookie prefix contract and DOM redirect sink.

Both checks are pure readings - one of Set-Cookie, one of inline script - so the
tests are the specification: every case below is a shape a real site produces.
"""

from __future__ import annotations

import pytest

from conftest import make_observation, run

from lowhunt.checks.cookieprefix import CookiePrefixCheck
from lowhunt.checks.domredirect import DomRedirectSinkCheck
from lowhunt.config import ScanConfig
from lowhunt.checks.base import CheckContext
from lowhunt.scope import Scope
from lowhunt.models import Target


def context(target: str = "https://example.com/") -> CheckContext:
    parsed = Target.parse(target)
    return CheckContext(ScanConfig(targets=[target]), None, parsed, Scope.from_target(parsed))


def cookie_names(cookies: tuple[str, ...], url: str = "https://example.com/"):
    observation = make_observation(url=url, set_cookies=cookies)
    findings = run(CookiePrefixCheck().run(context(url), observation))
    return [f.meta.get("cookie") for f in findings]


# --------------------------------------------------------------------------- #
# cookie prefixes
# --------------------------------------------------------------------------- #


def test_compliant_host_prefix_is_clean():
    assert cookie_names(("__Host-sid=abc; Path=/; Secure",)) == []


def test_host_prefix_without_secure_is_reported():
    assert cookie_names(("__Host-sid=abc; Path=/",)) == ["__Host-sid"]


def test_host_prefix_with_domain_is_reported():
    names = cookie_names(("__Host-sid=abc; Path=/; Secure; Domain=example.com",))
    assert names == ["__Host-sid"]


def test_host_prefix_with_wrong_path_is_reported():
    assert cookie_names(("__Host-sid=abc; Path=/app; Secure",)) == ["__Host-sid"]


def test_secure_prefix_without_secure_is_reported():
    assert cookie_names(("__Secure-token=abc; Path=/",)) == ["__Secure-token"]


def test_secure_prefix_compliant_is_clean():
    assert cookie_names(("__Secure-token=abc; Path=/; Secure",)) == []


def test_plain_cookies_are_ignored():
    assert cookie_names(("sid=abc; Path=/", "theme=dark")) == []


def test_prefix_finding_carries_the_broken_rules():
    observation = make_observation(set_cookies=("__Host-sid=1; Domain=example.com",))
    finding = run(CookiePrefixCheck().run(context(), observation))[0]
    assert finding.severity.name == "LOW"
    assert finding.confidence.name == "CONFIRMED"
    assert "__Host- cookie without Secure" in finding.meta["problems"]
    assert "__Host- cookie must not set Domain" in finding.meta["problems"]


# --------------------------------------------------------------------------- #
# DOM redirect sinks
# --------------------------------------------------------------------------- #


def dom_findings(script: str, url: str = "https://example.com/go?next=/home") -> list:
    observation = make_observation(url=url, inline_js=(script,))
    return run(DomRedirectSinkCheck().run(context(url), observation))


def test_dom_redirect_check_class_is_exercised_directly():
    """The gate wants an asserting test that names the class, not just a helper."""
    observation = make_observation(
        url="https://example.com/go?next=/home",
        inline_js=('location.href = new URLSearchParams(location.search).get("next");',),
    )
    findings = run(DomRedirectSinkCheck().run(context("https://example.com/go?next=/home"), observation))
    assert findings and findings[0].check_id == "LH-RDR-002"


def test_location_assignment_from_query_parameter_is_reported():
    script = 'const next = new URLSearchParams(location.search).get("next"); location.href = next;'
    findings = dom_findings(script)
    assert len(findings) == 1
    assert findings[0].severity.name == "LOW"
    assert findings[0].meta["params"] == ["next"]


def test_location_replace_from_location_search_is_reported():
    assert len(dom_findings("location.replace(location.search.slice(1));")) == 1


def test_constant_assignment_is_not_a_finding():
    assert dom_findings("location.href = '/home';") == []


def test_assignment_from_unrelated_variable_is_not_a_finding():
    assert dom_findings("const target = buildPath(); location.href = target;") == []


def test_parameter_name_must_exist_on_this_page():
    script = 'location.href = getParam("return_to");'
    assert dom_findings(script, url="https://example.com/go?next=/home") == []


def test_parameter_name_present_in_page_url_is_reported():
    script = 'location.href = getParam("return_to");'
    assert len(dom_findings(script, url="https://example.com/go?return_to=/x")) == 1


def test_sink_inside_long_script_keeps_a_short_evidence_line():
    script = "var a = 1;" * 200 + 'location.href = new URL(location).searchParams.get("next");'
    findings = dom_findings(script)
    assert len(findings) == 1
    assert len(findings[0].evidence.matched[0]) <= 220


@pytest.mark.parametrize("script", [
    "window.location = 'https://other.example/';",
    "document.location = '/safe';",
])
def test_assignments_without_url_input_are_clean(script):
    assert dom_findings(script) == []
