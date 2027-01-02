"""Fix-first ranking: published arithmetic, testable without a scanner."""

from __future__ import annotations

import json

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, Severity, Target
from lowhunt.priority import fix_first, rank, score


def make(check_id: str, severity: Severity, confidence: Confidence,
         *, cwe: tuple[str, ...] = (), proof: str = "", url: str = "http://h/a") -> Finding:
    meta = {"proof": proof} if proof else {}
    return Finding(
        check_id=check_id, title="t " + check_id, severity=severity, url=url,
        summary="s", confidence=confidence, cwe=cwe or ("CWE-000",),
        evidence=Evidence(request="GET /", response="200"), meta=meta,
    )


def test_exploited_confirmed_ranks_above_tentative_fingerprint():
    hot = make("LH-SQL-001", Severity.HIGH, Confidence.CONFIRMED, cwe=("CWE-89",))
    cold = make("LH-DOC-001", Severity.MEDIUM, Confidence.TENTATIVE)
    ranked = rank([cold, hot])
    assert ranked[0]["check"] == "LH-SQL-001"
    assert ranked[0]["priority"] > ranked[1]["priority"]
    assert "readily exploited" in ranked[0]["why"]


def test_proof_and_confidence_move_the_same_finding():
    confirmed = make("LH-X-001", Severity.MEDIUM, Confidence.CONFIRMED, proof="confirmed")
    guessed = make("LH-X-001", Severity.MEDIUM, Confidence.TENTATIVE, proof="fingerprint")
    hot, _ = score(confirmed)
    cold, _ = score(guessed)
    assert hot > cold


def test_fix_first_limits_and_keeps_order():
    findings = [
        make("LH-A-001", Severity.HIGH, Confidence.CONFIRMED, cwe=("CWE-89",)),
        make("LH-B-002", Severity.CRITICAL, Confidence.CONFIRMED, cwe=("CWE-918",)),
        make("LH-C-003", Severity.LOW, Confidence.TENTATIVE),
    ]
    top = fix_first(findings, limit=2)
    assert len(top) == 2
    assert top[0]["check"] == "LH-B-002"
    assert top[0]["priority"] >= top[1]["priority"]


def test_json_report_carries_fix_first():
    result = ScanResult(
        target=Target.parse("https://example.test"),
        findings=[make("LH-A-001", Severity.HIGH, Confidence.CONFIRMED, cwe=("CWE-89",))],
    )
    data = json.loads(result.to_json())
    assert data["fix_first"][0]["check"] == "LH-A-001"
    assert data["fix_first"][0]["why"]


def test_markdown_renders_a_fix_first_block(tmp_path):
    from lowhunt.report.markdown import MarkdownReporter

    result = ScanResult(
        target=Target.parse("https://example.test"),
        findings=[make("LH-A-001", Severity.HIGH, Confidence.CONFIRMED, cwe=("CWE-89",))],
    )
    text = MarkdownReporter(include_evidence=False).render(result)
    assert "## Fix first" in text
    assert "readily exploited" in text


def test_html_renders_a_fix_first_block():
    from lowhunt.report.html import HtmlReporter

    result = ScanResult(
        target=Target.parse("https://example.test"),
        findings=[make("LH-A-001", Severity.HIGH, Confidence.CONFIRMED, cwe=("CWE-89",))],
    )
    text = HtmlReporter(include_evidence=False).render(result)
    assert "Fix first" in text
    assert "readily exploited" in text
    assert "LH-A-001" in text
