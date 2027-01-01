"""Report chat: answers come from the report, or they are flagged."""

from __future__ import annotations

from lowhunt import ask

REPORT = {
    "target": {"url": "https://e.com"},
    "counts": {"high": 1, "low": 1},
    "findings": [
        {"id": "1", "check": "LH-SST-001", "severity": "high",
         "url": "https://e.com/greet?name=1", "title": "SSTI in name",
         "summary": "q evaluated {{7*7}}",
         "evidence": {"matched": ["{{7*7}}"], "response": "hello 49",
                      "note": "jinja delimiter"}},
        {"id": "2", "check": "LH-HDR-003", "severity": "low",
         "url": "https://e.com/", "title": "Missing CSP"},
    ],
}


def test_the_context_carries_counts_findings_and_evidence() -> None:
    text = ask.context_for(REPORT)
    assert "counts:" in text and '"high": 1' in text
    assert "LH-SST-001" in text and "LH-HDR-003" in text
    assert "hello 49" in text
    assert "note=jinja delimiter" in text


def test_the_prompt_forbids_outside_knowledge() -> None:
    prompt = ask.prompt_for(REPORT, "why is it high?")
    assert "ONLY the report" in prompt
    assert "not in the report" in prompt
    assert "why is it high?" in prompt


def test_grounding_accepts_what_the_report_contains() -> None:
    assert ask.grounded("LH-SST-001 at https://e.com/greet?name=1 is high", REPORT)
    assert ask.grounded("not in the report", REPORT)


def test_grounding_rejects_an_invented_check_or_host() -> None:
    assert not ask.grounded("LH-DES-999 is the cause", REPORT)
    assert not ask.grounded("see https://evil.example/x", REPORT)


def test_an_answer_records_the_context_digest() -> None:
    result = ask.answer(REPORT, "which are high?", model="fake",
                        ask=lambda prompt: "LH-SST-001 is high (#1).")
    assert result["grounded"] is True
    assert result["degraded"] is False
    assert len(result["digest"]) == 16


def test_a_missing_model_degrades_instead_of_inventing() -> None:
    def boom(prompt: str) -> str:
        raise OSError("ollama is down")

    result = ask.answer(REPORT, "anything", model="fake", ask=boom)
    assert result["degraded"] is True and result["answer"] == ""


def test_an_empty_answer_is_degraded() -> None:
    result = ask.answer(REPORT, "anything", model="fake", ask=lambda prompt: "   ")
    assert result["degraded"] is True


def test_a_long_report_is_truncated_in_the_context() -> None:
    big = {"findings": [{"id": str(i), "check": "LH-HDR-003", "severity": "low",
                        "url": "https://e.com/%d" % i, "title": "t"}
                       for i in range(50)]}
    text = ask.context_for(big)
    assert "more finding(s) not shown" in text
    assert text.count("#") <= ask.MAX_DETAIL + 2
