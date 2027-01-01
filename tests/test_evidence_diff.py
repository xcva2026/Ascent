"""The evidence diff must make the comparison visible, or admit it cannot."""

from __future__ import annotations

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, Severity, Target
from lowhunt.report.evidence_diff import EvidenceDiffReporter


def _result(*findings) -> ScanResult:
    result = ScanResult(target=Target.parse("https://example.com"))
    result.findings = list(findings)
    return result


def _finding(**kwargs) -> Finding:
    base = dict(check_id="LH-LFI-001", title="t", severity=Severity.HIGH,
                url="https://example.com/file?name=x", summary="s",
                confidence=Confidence.CONFIRMED)
    base.update(kwargs)
    return Finding(**base)


def test_the_payload_the_baseline_and_the_marked_line_all_appear():
    finding = _finding(evidence=Evidence(
        request="GET /file?name=../../etc/passwd HTTP/1.1\nHost: x",
        response="root:x:0:0:root:/root:/bin/bash\nsome other line",
        note="signature 'root:x:0:0:' absent from the baseline page",
        matched=("root:x:0:0:",),
    ))
    text = EvidenceDiffReporter().render(_result(finding))
    assert "LH-LFI-001" in text
    assert "payload" in text and "../../etc/passwd" in text
    assert "absent from the baseline" in text
    assert "+ root:x:0:0:" in text          # the marked line
    assert "some other line" in text
    assert "+ some other line" not in text  # unmarked line stays unmarked


def test_a_finding_without_a_baseline_says_so_instead_of_inventing_one():
    finding = _finding(evidence=Evidence(request="GET /x HTTP/1.1", response="ok"))
    text = EvidenceDiffReporter().render(_result(finding))
    assert "no baseline recorded" in text


def test_a_finding_without_a_response_says_so():
    finding = _finding(evidence=Evidence(request="GET /x HTTP/1.1", note="n"))
    text = EvidenceDiffReporter().render(_result(finding))
    assert "response not recorded" in text


def test_empty_report_renders_a_header_not_an_exception():
    text = EvidenceDiffReporter().render(_result())
    assert text.startswith("evidence diff - 0 finding(s)")
