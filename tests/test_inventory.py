"""Inventory layer: fingerprint, surface, posture, and the three new checks.

The inventory is what turns a list of findings into a picture of a target, so it
gets the same treatment as a check: positive case, decoy, and a guarantee that it
adds no requests of its own.
"""

from __future__ import annotations

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.adminpanel import ActuatorExposureCheck, AdminConsoleExposureCheck
from lowhunt.checks.base import CheckContext
from lowhunt.checks.secrets import HardcodedSecretCheck
from lowhunt.config import ScanConfig
from lowhunt.fingerprint import profile as tech_profile
from lowhunt.models import Target
from lowhunt.posture import grade, score
from lowhunt.scope import Scope
from lowhunt.surface import Surface, harvest

TEXT = {"content-type": "text/html; charset=utf-8"}


def context(target: str = "https://example.com/", transport=None) -> CheckContext:
    parsed = Target.parse(target)
    return CheckContext(ScanConfig(targets=[target], rate=0), transport, parsed, Scope.from_target(parsed))


# --------------------------------------------------------------------------- #
# fingerprint
# --------------------------------------------------------------------------- #


def test_fingerprint_reads_server_and_framework_markers():
    snapshot = make_snapshot(headers={"server": "nginx/1.24", "x-powered-by": "PHP/8.2"},
                             body="<link href='/wp-content/x.css'>")
    names = tech_profile(snapshot, "<link href='/wp-content/x.css'>").names
    assert "nginx" in names and "PHP" in names and "WordPress" in names


def test_fingerprint_flags_a_cdn_header_as_waf():
    snapshot = make_snapshot(headers={"server": "cloudflare", "cf-ray": "abc"})
    assert tech_profile(snapshot, "").waf


def test_fingerprint_is_silent_on_a_blank_response():
    assert tech_profile(make_snapshot(), "").names == []


# --------------------------------------------------------------------------- #
# surface
# --------------------------------------------------------------------------- #


def test_surface_harvests_js_calls_and_forms():
    observation = make_observation(
        url="https://example.com/app",
        inline_js=('fetch("/api/v1/products?page=2"); axios.get("/api/v1/user/7");',),
    )
    surface = Surface()
    harvest(observation, "https://example.com", surface)
    data = surface.as_dict()
    paths = {row["path"] for row in data["endpoints"]}
    assert any("/api/v1/products" in path for path in paths)
    assert "page" in data["params"]
    assert data["endpoint_count"] >= 2


def test_surface_ignores_third_party_scripts():
    observation = make_observation(url="https://example.com/", inline_js=('fetch("https://cdn.other/x");',))
    surface = Surface()
    harvest(observation, "https://example.com", surface)
    assert all("cdn.other" not in row["path"] for row in surface.as_dict()["endpoints"])


# --------------------------------------------------------------------------- #
# posture
# --------------------------------------------------------------------------- #


def test_posture_grades_are_ordered_and_bounded():
    assert grade({"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}) == "A"
    # This used to be "in (D, E, F)" because the grade table was ordered the wrong
    # way round and only A/F were reachable; three highs is score 55, which is a C.
    assert grade({"high": 3}) == "C"
    assert score({"high": 1}) < score({"medium": 1}) < 100
    assert score({"critical": 10}) == 0


# --------------------------------------------------------------------------- #
# secrets
# --------------------------------------------------------------------------- #


def test_aws_key_in_inline_script_is_high_and_masked():
    key = "AKIA7QZ2X4M9K3L8P5RT"
    observation = make_observation(
        url="https://example.com/app.js",
        body="<script>var k='" + key + "';</script>",
        inline_js=("var k='" + key + "';",),
    )
    findings = run(HardcodedSecretCheck().run(context(), observation))
    assert findings and findings[0].severity.name == "HIGH"
    rendered = str(findings[0].evidence.as_dict())
    assert key not in rendered, "evidence must be masked"


def test_vendor_documentation_example_key_is_ignored():
    """AWS's own sample key appears in half the tutorials on the internet."""
    observation = make_observation(
        body="<p>Example: AKIAIOSFODNN7EXAMPLE from the AWS docs.</p>",
        inline_js=("var k = 'AKIAIOSFODNN7EXAMPLE';",),
    )
    assert run(HardcodedSecretCheck().run(context(), observation)) == []


def test_low_entropy_key_is_ignored():
    observation = make_observation(body="<script>var k='AKIAAAAAAAAAAAAAAAAA';</script>",
                                   inline_js=("var k='AKIAAAAAAAAAAAAAAAAA';",))
    assert run(HardcodedSecretCheck().run(context(), observation)) == []


def test_private_key_block_is_detected():
    body = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
    findings = run(HardcodedSecretCheck().run(context(), make_observation(body=body, inline_js=(body,))))
    assert findings and findings[0].severity.name == "HIGH"


def test_ordinary_page_has_no_secret_finding():
    assert run(HardcodedSecretCheck().run(context(), make_observation(body="<p>hello</p>"))) == []


# --------------------------------------------------------------------------- #
# admin consoles and actuator
# --------------------------------------------------------------------------- #


def test_server_status_is_medium():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body="<h1>Apache Server Status for 127.0.0.1</h1>", headers=TEXT))
    target = Target.parse("https://example.com/")
    findings = run(AdminConsoleExposureCheck().run(context(transport=router), target))
    assert findings and findings[0].severity.name == "MEDIUM"


def test_plain_admin_page_without_marker_is_ignored():
    router = FakeTransport(lambda url, kw: make_snapshot(
        url=url, body="<html>welcome</html>", headers=TEXT))
    target = Target.parse("https://example.com/")
    assert run(AdminConsoleExposureCheck().run(context(transport=router), target)) == []


def test_actuator_env_with_two_markers_is_high():
    body = '{"activeProfiles":["prod"],"propertySources":[]}'
    router = FakeTransport(lambda url, kw: make_snapshot(url=url, body=body, headers=TEXT))
    target = Target.parse("https://example.com/")
    findings = run(ActuatorExposureCheck().run(context(transport=router), target))
    assert findings and findings[0].severity.name == "HIGH"


def test_actuator_health_is_not_env_exposure():
    router = FakeTransport(lambda url, kw: make_snapshot(url=url, body='{"status":"UP"}', headers=TEXT))
    assert run(ActuatorExposureCheck().run(
        context(transport=router), Target.parse("https://example.com/"))) == []


# --------------------------------------------------------------------------- #
# posture: repeated rows from one check have diminishing weight
# --------------------------------------------------------------------------- #


def test_repeated_findings_from_one_check_have_diminishing_weight():
    from lowhunt.models import Finding, Severity
    from lowhunt.posture import describe_findings, score_findings

    def finding(check_id: str, severity: Severity) -> Finding:
        return Finding(check_id=check_id, title="t", severity=severity,
                       url="http://h/", summary="s")

    single = score_findings([finding("LH-A-001", Severity.LOW)])
    repeated = score_findings([finding("LH-A-001", Severity.LOW)] * 12)
    distinct = score_findings([finding(f"LH-A-{i:03d}", Severity.LOW) for i in range(12)])
    assert single == 98.0
    assert repeated > distinct          # one noisy check cannot sink the grade alone
    assert describe_findings([finding("LH-A-001", Severity.HIGH)])["grade"] == "B"
