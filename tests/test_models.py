"""Domain model: parsing, fingerprints, aggregation."""

from __future__ import annotations

import json

import pytest

from lowhunt.models import (
    Evidence,
    Field,
    Finding,
    Form,
    ScanResult,
    ScanStats,
    Severity,
    Target,
)


# --------------------------------------------------------------------------- #
# Severity
# --------------------------------------------------------------------------- #


def test_severity_parse_accepts_aliases_and_numbers():
    assert Severity.parse("LOW") is Severity.LOW
    assert Severity.parse("low") is Severity.LOW
    assert Severity.parse("informational") is Severity.INFO
    assert Severity.parse(2) is Severity.MEDIUM
    assert Severity.parse(Severity.HIGH) is Severity.HIGH


def test_severity_parse_rejects_nonsense():
    with pytest.raises(ValueError):
        Severity.parse("catastrophic")


def test_severity_is_orderable():
    assert Severity.CRITICAL > Severity.HIGH > Severity.INFO
    assert Severity.LOW.at_least(Severity.INFO)
    assert not Severity.INFO.at_least(Severity.LOW)


# --------------------------------------------------------------------------- #
# Target
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("raw,expected", [
    ("https://example.com", "https://example.com"),
    ("https://example.com/", "https://example.com"),
    ("https://Example.COM/App/", "https://example.com/App"),
    ("example.com", "https://example.com"),
    ("http://example.com:8080/x", "http://example.com:8080/x"),
])
def test_target_parse_normalises(raw, expected):
    target = Target.parse(raw)
    assert target.url == expected


def test_target_derived_coordinates():
    target = Target.parse("https://example.com/app")
    assert target.origin == "https://example.com"
    assert target.root == "https://example.com/"
    assert target.port == 443
    assert target.path == "/app"


def test_target_keeps_non_default_port():
    target = Target.parse("https://example.com:8443/")
    assert target.netloc == "example.com:8443"
    assert target.origin == "https://example.com:8443"


def test_target_rejects_bad_input():
    with pytest.raises(ValueError):
        Target.parse("")
    with pytest.raises(ValueError):
        Target.parse("ftp://example.com")


def test_target_detects_ip():
    assert Target.parse("http://127.0.0.1:8000").is_ip
    assert not Target.parse("https://example.com").is_ip


# --------------------------------------------------------------------------- #
# Finding / fingerprint
# --------------------------------------------------------------------------- #


def make_finding(**kw) -> Finding:
    base = dict(
        check_id="LH-TEST-001",
        title="t",
        severity=Severity.LOW,
        url="https://example.com/a?id=1",
        summary="s",
    )
    base.update(kw)
    return Finding(**base)


def test_fingerprint_ignores_query_values():
    a = make_finding(url="https://example.com/a?id=1")
    b = make_finding(url="https://example.com/a?id=999")
    assert a.fingerprint == b.fingerprint


def test_fingerprint_ignores_fragment_and_host_case():
    a = make_finding(url="https://Example.com/a#top")
    b = make_finding(url="https://example.com/a")
    assert a.fingerprint == b.fingerprint


def test_fingerprint_differs_by_slot():
    a = make_finding(meta={"slot": "x"})
    b = make_finding(meta={"slot": "y"})
    assert a.fingerprint != b.fingerprint


def test_fingerprint_differs_by_path():
    a = make_finding(url="https://example.com/a")
    b = make_finding(url="https://example.com/b")
    assert a.fingerprint != b.fingerprint


def test_finding_serialisation_roundtrip():
    f = make_finding(cwe=("CWE-79",), tags=("xss",), evidence=Evidence(request="GET /"))
    payload = f.as_dict()
    assert payload["severity"] == "low"
    assert payload["cwe"] == ["CWE-79"]
    assert payload["evidence"]["request"] == "GET /"
    json.dumps(payload)  # must be JSON-serialisable


def test_evidence_clips_long_bodies():
    blob = "A" * 10_000
    ev = Evidence(response=blob)
    rendered = ev.render()
    assert "bytes elided" in rendered
    assert len(rendered) < len(blob)


# --------------------------------------------------------------------------- #
# ScanResult
# --------------------------------------------------------------------------- #


def test_result_dedupe_keeps_first():
    target = Target.parse("https://example.com")
    result = ScanResult(target=target)
    result.findings = [
        make_finding(url="https://example.com/x?id=1"),
        make_finding(url="https://example.com/x?id=2"),
        make_finding(url="https://example.com/y"),
    ]
    removed = result.dedupe()
    assert removed == 1
    assert len(result.findings) == 2


def test_result_counts_and_risk_score():
    target = Target.parse("https://example.com")
    result = ScanResult(
        target=target,
        findings=[
            make_finding(severity=Severity.MEDIUM, url="https://example.com/1"),
            make_finding(severity=Severity.LOW, url="https://example.com/2"),
            make_finding(severity=Severity.LOW, url="https://example.com/3"),
        ],
        stats=ScanStats(requests=10, elapsed_s=1.5),
    )
    counts = result.counts()
    assert counts["medium"] == 1
    assert counts["low"] == 2
    assert 0 < result.risk_score <= 100


def test_result_sorted_findings_puts_severe_first():
    target = Target.parse("https://example.com")
    result = ScanResult(
        target=target,
        findings=[
            make_finding(severity=Severity.INFO, url="https://example.com/1"),
            make_finding(severity=Severity.MEDIUM, url="https://example.com/2"),
        ],
    )
    ordered = result.sorted_findings()
    assert ordered[0].severity is Severity.MEDIUM


def test_result_json_is_parseable():
    target = Target.parse("https://example.com")
    result = ScanResult(target=target, findings=[make_finding()], stats=ScanStats())
    data = json.loads(result.to_json())
    assert data["tool"] == "lowhunt"
    assert data["target"]["host"] == "example.com"
    assert len(data["findings"]) == 1


# --------------------------------------------------------------------------- #
# Form
# --------------------------------------------------------------------------- #


def test_form_parameter_names():
    form = Form(
        action="/login",
        method="post",
        fields=(Field("user"), Field("pass", type="password"), Field("")),
    )
    assert form.parameter_names == ("user", "pass")
