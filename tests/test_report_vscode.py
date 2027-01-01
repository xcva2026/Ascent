"""C4: the editor format is one line per finding and nothing else.

The shape is the contract: editors split on the last ': ' pair, so a message that
contains a newline or a stray colon silently breaks the whole file. These tests
pin the shape, the severity words and the empty result.
"""

from __future__ import annotations

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity, Target
from lowhunt.report import VscodeReporter


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(
        target=Target.parse("https://example.com"),
        findings=list(findings),
        stats=ScanStats(requests=1, pages=1, elapsed_s=0.1),
        started_at="2025-01-01T00:00:00+00:00",
        finished_at="2025-01-01T00:00:01+00:00",
        version="2.5.0-200",
    )


def _finding(check_id: str, severity: Severity, title: str, url: str) -> Finding:
    return Finding(
        check_id=check_id, title=title, severity=severity, url=url, summary="s",
        confidence=Confidence.FIRM, evidence=Evidence(request="GET / HTTP/1.1"),
    )


def test_one_line_per_finding_and_severity_words():
    text = VscodeReporter().render(_result(
        _finding("LH-FIL-001", Severity.HIGH, "Sensitive file", "https://example.com/.env"),
        _finding("LH-HDR-003", Severity.MEDIUM, "Missing CSP", "https://example.com/"),
        _finding("LH-INF-017", Severity.INFO, "Version leak", "https://example.com/x"),
    ))
    lines = text.strip().splitlines()
    assert len(lines) == 3
    assert lines[0] == "https://example.com/.env:1:1: error: LH-FIL-001 Sensitive file"
    assert "warning:" in lines[1]
    assert "info:" in lines[2]


def test_titles_with_newlines_stay_on_one_line():
    finding = _finding("LH-XSS-001", Severity.LOW, "Reflected\nmarker", "https://example.com/s")
    text = VscodeReporter().render(_result(finding)).strip()
    assert text.count("\n") == 0
    assert "Reflected marker" in text


def test_empty_result_is_empty_string():
    assert VscodeReporter().render(_result()) == ""
