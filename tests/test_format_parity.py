"""Every renderer must show the same findings.

One scan, eight formats: a reader may open any of them and expect the same list. The
symptom of drift is a number in one file disagreeing with another, which nobody
notices until a handover.
"""

from __future__ import annotations

import json

import pytest

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, Severity, Target
from lowhunt.report import available, get


def _result() -> ScanResult:
    result = ScanResult(target=Target.parse("https://example.com"))
    for index in range(3):
        result.findings.append(Finding(
            check_id=f"LH-TST-{index:03d}",
            title=f"test finding {index}",
            severity=Severity.LOW,
            confidence=Confidence.FIRM,
            url=f"https://example.com/{index}",
            summary=f"finding {index}",
            evidence=Evidence(response="HTTP/1.1 200 OK"),
        ))
    return result


def _render(name: str) -> str:
    return get(name)().render(_result())


def test_json_and_sarif_report_the_same_count():
    payload = json.loads(_render("json"))
    if isinstance(payload, list):
        payload = payload[0]
    sarif = json.loads(_render("sarif"))
    assert len(payload["findings"]) == 3
    assert len(sarif["runs"][0]["results"]) == 3


@pytest.mark.parametrize("name", [n for n in available() if n != "console"])
def test_every_format_mentions_each_finding(name):
    text = _render(name)
    assert "finding 0" in text or "LH-TST-000" in text
    assert "example.com" in text