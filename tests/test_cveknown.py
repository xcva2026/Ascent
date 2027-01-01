"""A version match is a lead with evidence, not a proven exploit."""

from __future__ import annotations

from lowhunt.checks.cveknown import findings_for, pairs_from_names
from lowhunt.models import Confidence, Severity


def test_only_names_with_a_version_become_pairs() -> None:
    assert pairs_from_names(["nginx/1.24.0", "PHP", "apache/2.4"]) == [
        ("nginx", "1.24.0"), ("apache", "2.4")]


def test_an_exact_match_produces_a_cve_finding() -> None:
    found = findings_for([("tomcat", "7.0")])
    assert len(found) == 1
    assert found[0].check_id == "LH-CVE-001"
    assert found[0].severity is Severity.HIGH          # cvss 8.1 in the shipped index
    assert found[0].confidence is Confidence.FIRM      # not confirmed: reachability untested


def test_the_evidence_lists_the_cves_and_the_recorded_versions() -> None:
    finding = findings_for([("tomcat", "7.0")])[0]
    assert "CVE-2017-12617" in finding.evidence["matched"]
    assert "recorded 7.0.0" in finding.evidence["matched"]


def test_a_product_with_no_usable_version_is_silent() -> None:
    # php is in the index only with "*" rows: a finding here would flag every build.
    assert findings_for([("php", "7.4.3")]) == []


def test_an_unknown_product_is_silent() -> None:
    assert findings_for([("nothing-here", "1.0")]) == []


def test_the_note_says_what_could_not_be_attributed() -> None:
    finding = findings_for([("tomcat", "7.0")])[0]
    assert "cannot be tied to a version" in finding.evidence["note"]


def test_the_check_exists_in_the_registry() -> None:
    from lowhunt.registry import discover

    assert "LH-CVE-001" in {meta.id for meta in discover()}
