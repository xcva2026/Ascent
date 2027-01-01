"""Reporters: structure, serialisation, and file writing."""

from __future__ import annotations

import csv
import io
import json
import os
import xml.etree.ElementTree as ET

import pytest

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity, Target
from lowhunt.report import (
    ConsoleReporter,
    CsvReporter,
    HtmlReporter,
    JsonReporter,
    JunitReporter,
    MarkdownReporter,
    SarifReporter,
    available,
    get,
    write_all,
)


@pytest.fixture
def result() -> ScanResult:
    target = Target.parse("https://example.com")
    findings = [
        Finding(
            check_id="LH-HDR-003",
            title="Missing Content-Security-Policy",
            severity=Severity.LOW,
            url="https://example.com",
            summary="No CSP header.",
            remediation="Add a CSP.",
            cwe=("CWE-693",),
            owasp=("A05:2021",),
            tags=("headers",),
            evidence=Evidence(request="GET / HTTP/1.1", response="HTTP/1.1 200 OK"),
        ),
        Finding(
            check_id="LH-COR-001",
            title="CORS reflects arbitrary origin",
            severity=Severity.MEDIUM,
            url="https://example.com/api",
            summary="ACAO reflected with credentials.",
            confidence=Confidence.CONFIRMED,
            cwe=("CWE-942",),
            evidence=Evidence(matched=("access-control-allow-origin: https://evil.test",)),
        ),
    ]
    return ScanResult(
        target=target,
        findings=findings,
        stats=ScanStats(requests=42, pages=3, elapsed_s=1.25),
        started_at="2025-01-01T00:00:00+00:00",
        finished_at="2025-01-01T00:00:02+00:00",
        version="1.0.0",
    )


def test_available_lists_formats():
    formats = available()
    for expected in ("console", "json", "sarif", "markdown", "html"):
        assert expected in formats


def test_get_unknown_format_raises():
    with pytest.raises(KeyError):
        get("docx")


def test_json_report_is_valid(result):
    data = json.loads(JsonReporter().render(result))
    assert data["target"]["host"] == "example.com"
    assert len(data["findings"]) == 2
    assert data["findings"][0]["severity"] == "medium"     # sorted, most severe first


def test_sarif_structure(result):
    data = json.loads(SarifReporter().render(result))
    assert data["version"] == "2.1.0"
    run_block = data["runs"][0]
    assert run_block["tool"]["driver"]["name"] == "lowhunt"
    assert len(run_block["tool"]["driver"]["rules"]) == 2
    assert len(run_block["results"]) == 2
    levels = {r["ruleId"]: r["level"] for r in run_block["results"]}
    assert levels["LH-COR-001"] == "warning"
    assert levels["LH-HDR-003"] == "note"
    for res in run_block["results"]:
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("https://")
        assert res["partialFingerprints"]["lowhuntFingerprint/v1"]


def test_sarif_fingerprints_are_stable(result):
    a = json.loads(SarifReporter().render(result))
    b = json.loads(SarifReporter().render(result))
    fa = [r["partialFingerprints"]["lowhuntFingerprint/v1"] for r in a["runs"][0]["results"]]
    fb = [r["partialFingerprints"]["lowhuntFingerprint/v1"] for r in b["runs"][0]["results"]]
    assert fa == fb


def test_markdown_contains_sections(result):
    text = MarkdownReporter().render(result)
    assert "# lowhunt report" in text
    assert "## Summary" in text
    assert "## Details" in text
    assert "LH-COR-001" in text
    assert "Evidence" in text


def test_html_is_wellformed_enough(result):
    text = HtmlReporter().render(result)
    assert text.startswith("<!doctype html>")
    assert "LH-COR-001" in text
    assert "&lt;" not in text or "CWE" in text
    assert text.rstrip().endswith("</html>")


def test_csv_roundtrips(result):
    text = CsvReporter().render(result)
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][0] == "id"
    assert len(rows) == 3


def test_junit_is_parseable_xml(result):
    text = JunitReporter().render(result)
    root = ET.fromstring(text)
    assert root.tag == "testsuite"
    assert root.get("name", "").startswith("lowhunt:")


def test_reporter_writes_file(result, tmp_path):
    path = JsonReporter().write(result, str(tmp_path), "scan")
    assert os.path.isfile(path)
    with open(path, encoding="utf-8") as fh:
        assert json.load(fh)["tool"] == "lowhunt"


def test_write_all_skips_console(result, tmp_path):
    written = write_all(result, ["console", "json", "sarif"], str(tmp_path), "s")
    assert len(written) == 2
    assert all(os.path.isfile(p) for p in written)


def test_console_reporter_does_not_raise(result, capsys):
    ConsoleReporter(verbose=True).print_result(result)
    captured = capsys.readouterr()
    assert captured.out  # something was printed


def test_empty_result_reports_cleanly():
    result = ScanResult(target=Target.parse("https://empty.example"), stats=ScanStats())
    assert "no findings" in MarkdownReporter().render(result).lower()
    assert json.loads(JsonReporter().render(result))["findings"] == []
    ConsoleReporter().print_result(result)   # must not raise
