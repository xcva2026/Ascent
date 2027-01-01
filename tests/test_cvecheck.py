"""Version matching, and the limits it refuses to cross."""

from __future__ import annotations

from lowhunt import cvecheck

SAMPLE = {
    "apache:tomcat": [
        {"cve": "CVE-2017-12615", "range": "7.0", "cvss": 8.1, "epss": 0.99,
         "verified": False},
        {"cve": "CVE-2018-11784", "range": "*", "cvss": 4.3, "epss": 0.97,
         "verified": False},
    ],
    "f5:nginx": [
        {"cve": "CVE-2019-0001", "range": "1.18", "cvss": 5.0, "epss": 0.2,
         "verified": True},
    ],
}


def test_a_trailing_zero_does_not_create_a_different_version() -> None:
    assert cvecheck.normalise_version("1.18.0") == "1.18"
    assert cvecheck.normalise_version("v1.0") == "1"


def test_an_exact_version_match_is_reported() -> None:
    result = cvecheck.lookup("tomcat", "7.0", SAMPLE)
    assert [entry.cve for entry in result.exact] == ["CVE-2017-12615"]
    assert result.confirmed is True


def test_a_star_row_is_counted_and_never_attributed() -> None:
    result = cvecheck.lookup("tomcat", "7.0", SAMPLE)
    assert result.unversioned == 1                       # CVE-2018-11784 exists...
    assert all(entry.cve != "CVE-2018-11784" for entry in result.exact)   # ...but no


def test_a_version_that_does_not_match_reports_nothing_but_the_count() -> None:
    result = cvecheck.lookup("tomcat", "9.0", SAMPLE)
    assert result.exact == []
    assert "no usable version" in cvecheck.explain(result)


def test_the_vendor_prefix_is_not_needed() -> None:
    assert cvecheck.lookup("nginx", "1.18.0", SAMPLE).confirmed is True


def test_an_unknown_product_is_silent() -> None:
    result = cvecheck.lookup("nothing-here", "1.0", SAMPLE)
    assert result.exact == [] and result.unversioned == 0
    assert "nothing recorded" in cvecheck.explain(result)


def test_results_are_ordered_by_likely_exploitation() -> None:
    index = {"x:y": [
        {"cve": "CVE-LOW", "range": "2.0", "cvss": 3.0, "epss": 0.01, "verified": False},
        {"cve": "CVE-HIGH", "range": "2.0", "cvss": 9.0, "epss": 0.9, "verified": False},
    ]}
    result = cvecheck.lookup("y", "2.0", index)
    assert [entry.cve for entry in result.exact] == ["CVE-HIGH", "CVE-LOW"]


def test_the_real_index_loads_and_answers() -> None:
    result = cvecheck.lookup("tomcat", "7.0")
    assert result.exact, "the shipped index should know about tomcat 7.0"
