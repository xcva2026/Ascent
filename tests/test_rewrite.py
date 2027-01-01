"""Rewriting wording: the claims stay, the sentence changes."""

from __future__ import annotations

from lowhunt import rewrite

FINDING = {
    "id": "r1",
    "check": "LH-HDR-003",
    "title": "Missing CSP",
    "severity": "low",
    "summary": "No Content-Security-Policy delivered with this document.",
    "evidence": {"matched": ["csp"], "response": "<html></html>"},
}


def test_a_plain_restatement_passes_the_guards() -> None:
    assert rewrite.verdict(FINDING["summary"],
                           "The document does not send a Content-Security-Policy header.") == ""


def test_short_long_and_invented_facts_are_rejected() -> None:
    summary = FINDING["summary"]
    assert rewrite.verdict(summary, "Too short.") == "too short"
    assert rewrite.verdict(summary, "x" * (rewrite.MAX_CHARS + 10)) == "too long"
    assert rewrite.verdict(summary, "No CSP is sent, which is 2 problems.") == "invented a number"
    assert rewrite.verdict(summary, "See https://evil.example/x for the CSP problem.") == (
        "invented a host")


def test_talking_about_the_report_is_rejected() -> None:
    assert rewrite.verdict(FINDING["summary"],
                           "The summary indicates that the document has no CSP.") == (
        "talks about the report, not the site")
    assert rewrite.verdict(FINDING["summary"],
                           "This finding shows the document has no CSP.") != ""


def test_a_good_rewrite_is_returned_with_its_digest() -> None:
    text, digest = rewrite.rewrite(
        FINDING, model="fake",
        ask=lambda p: "The document is served without a Content-Security-Policy header.")
    assert text.startswith("The document is served")
    assert len(digest) == 16


def test_a_rejected_rewrite_leaves_the_report_alone() -> None:
    text, digest = rewrite.rewrite(FINDING, model="fake",
                                   ask=lambda p: "The summary indicates something.")
    assert text == "" and len(digest) == 16


def test_a_missing_model_changes_nothing() -> None:
    def boom(prompt: str) -> str:
        raise OSError("ollama is down")

    text, digest = rewrite.rewrite(FINDING, model="fake", ask=boom)
    assert text == "" and len(digest) == 16


def test_applying_a_rewrite_keeps_every_claim() -> None:
    text, digest = rewrite.rewrite(
        FINDING, model="fake",
        ask=lambda p: "The document is served without a Content-Security-Policy.")
    out = rewrite.apply({"findings": [dict(FINDING)]}, {FINDING["id"]: (text, digest)})
    finding = out["findings"][0]
    assert finding["summary"] == FINDING["summary"]          # original untouched
    assert finding["severity"] == FINDING["severity"]
    assert finding["evidence"] == FINDING["evidence"]
    assert finding["summary_ai"] == text
    assert out["ai_rewritten"] == 1


def test_a_finding_without_a_rewrite_gets_no_field() -> None:
    out = rewrite.apply({"findings": [dict(FINDING)]}, {})
    assert "summary_ai" not in out["findings"][0]
    assert "ai_rewritten" not in out
