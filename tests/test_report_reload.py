"""Tests for offline report re-rendering and the confidence / proof floors."""

from __future__ import annotations

import json

import pytest

from lowhunt.cli import main as cli_main
from lowhunt.config import ScanConfig
from lowhunt.engine import apply_verdict_floors
from lowhunt.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity, Target
from lowhunt.proof import Proof
from lowhunt.report import reload as reload_mod


def make_finding(check_id: str, confidence: Confidence, *, proof: str = "",
                 slot: str = "") -> Finding:
    meta = {"proof": proof} if proof else {}
    if slot:
        meta["slot"] = slot
    return Finding(
        check_id=check_id,
        title="t " + check_id,
        severity=Severity.MEDIUM,
        url="https://example.test/a",
        summary="s " + check_id,
        confidence=confidence,
        evidence=Evidence(request="GET / HTTP/1.1", response="200 OK"),
        meta=meta,
    )


def build_result() -> ScanResult:
    result = ScanResult(
        target=Target.parse("https://example.test"),
        findings=[
            make_finding("LH-COR-001", Confidence.CONFIRMED, slot="a"),
            make_finding("LH-HDR-003", Confidence.FIRM, slot="b"),
            make_finding("LH-XSS-001", Confidence.TENTATIVE, slot="c"),
        ],
        stats=ScanStats(requests=12, pages=2, checks_run=5),
        started_at="2027-01-02T00:00:00+00:00",
        finished_at="2027-01-02T00:00:10+00:00",
        version="1.0.0-b3",
        tech=("nginx",),
        grade="C",
        score=62.5,
    )
    return result


def test_round_trip_keeps_fingerprints_and_verdicts():
    original = build_result()
    data = json.loads(original.to_json())
    rebuilt = reload_mod.from_mapping(data)
    assert [f.fingerprint for f in rebuilt.findings] == [f.fingerprint for f in original.findings]
    assert rebuilt.grade == "C" and rebuilt.score == 62.5
    assert rebuilt.tech == ("nginx",)
    assert rebuilt.stats.requests == 12
    verdicts = data["verdicts"]
    assert verdicts["confidence"] == {"tentative": 1, "firm": 1, "confirmed": 1}
    assert verdicts["proof"] == {"confirmed": 1, "differential": 2, "fingerprint": 0}
    assert verdicts["weakest_proof"] == "differential"


def test_apply_filters_by_confidence_and_proof():
    result = build_result()
    reload_mod.apply_filters(result, min_confidence="firm")
    assert {f.check_id for f in result.findings} == {"LH-COR-001", "LH-HDR-003"}

    result = build_result()
    reload_mod.apply_filters(result, min_proof="confirmed")
    assert {f.check_id for f in result.findings} == {"LH-COR-001"}

    result = build_result()
    reload_mod.apply_filters(result, min_proof="differential")
    assert len(result.findings) == 3


def test_apply_filters_rejects_unknown_levels():
    with pytest.raises(ValueError):
        reload_mod.apply_filters(build_result(), min_confidence="certain")
    with pytest.raises(ValueError):
        reload_mod.apply_filters(build_result(), min_proof="strong")


def test_config_validates_confidence_and_proof():
    config = ScanConfig(targets=["https://example.test"], min_confidence="confirmed",
                        min_proof="differential")
    assert config.min_confidence_enum is Confidence.CONFIRMED
    assert config.min_proof_enum is Proof.DIFFERENTIAL
    assert config.validate() == []

    bad = ScanConfig(targets=["https://example.test"], min_confidence="nope")
    assert any("min_confidence" in problem for problem in bad.validate())
    bad_proof = ScanConfig(targets=["https://example.test"], min_proof="nope")
    assert any("min_proof" in problem for problem in bad_proof.validate())


def test_engine_floors_keep_the_expected_findings():
    findings = [
        make_finding("LH-COR-001", Confidence.CONFIRMED),
        make_finding("LH-HDR-003", Confidence.FIRM),
        make_finding("LH-XSS-001", Confidence.TENTATIVE),
    ]
    config = ScanConfig(targets=["https://example.test"], min_confidence="firm")
    assert [f.check_id for f in apply_verdict_floors(findings, config)] == [
        "LH-COR-001", "LH-HDR-003"]
    config = ScanConfig(targets=["https://example.test"], min_proof="confirmed")
    assert [f.check_id for f in apply_verdict_floors(findings, config)] == ["LH-COR-001"]


def test_report_command_rerenders_offline(tmp_path, capsys):
    source = tmp_path / "scan.json"
    source.write_text(build_result().to_json(), encoding="utf-8")
    out = tmp_path / "out"
    code = cli_main([
        "report", str(source), "--format", "html,markdown,sarif", "-o", str(out),
    ])
    assert code == 0
    assert (out / "scan.html").is_file()
    assert "LH-COR-001" in (out / "scan.html").read_text(encoding="utf-8")
    assert (out / "scan.sarif").is_file()
    sarif = json.loads((out / "scan.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"]
    printed = capsys.readouterr().out
    assert "scan.html" in printed


def test_report_command_applies_filters(tmp_path):
    source = tmp_path / "scan.json"
    source.write_text(build_result().to_json(), encoding="utf-8")
    out = tmp_path / "filtered"
    code = cli_main([
        "report", str(source), "--format", "json", "-o", str(out),
        "--min-confidence", "confirmed",
    ])
    assert code == 0
    data = json.loads((out / "scan.json").read_text(encoding="utf-8"))
    assert [item["check"] for item in data["findings"]] == ["LH-COR-001"]


def test_report_command_rejects_unknown_format(tmp_path, capsys):
    source = tmp_path / "scan.json"
    source.write_text(build_result().to_json(), encoding="utf-8")
    code = cli_main(["report", str(source), "--format", "exe", "-o", str(tmp_path / "x")])
    assert code == 2
    assert "unknown format" in capsys.readouterr().err
