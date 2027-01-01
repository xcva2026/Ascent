"""The structured judge: an answer that cannot make a report worse."""

from __future__ import annotations

from lowhunt import judge as judge_mod

FINDING = {
    "id": "abc123",
    "check": "LH-XSS-001",
    "severity": "low",
    "url": "https://shop.example/search?q=1",
    "title": "Unescaped reflection",
    "summary": "the parameter is echoed verbatim",
    "evidence": {"matched": ["<lhm1>"], "response": "<p>hello <lhm1></p>"},
}


def ask(text: str) -> str:
    return text


def test_the_prompt_states_the_answer_shape() -> None:
    prompt = judge_mod.prompt_for(FINDING)
    assert "is_real" in prompt and "confidence" in prompt
    assert "LH-XSS-001" in prompt
    assert "shop.example" in prompt


def test_parse_accepts_only_the_agreed_object() -> None:
    ok = judge_mod.parse('{"is_real": true, "why": "echoed raw", "confidence": "high"}')
    assert ok == {"is_real": True, "why": "echoed raw", "confidence": "high"}
    assert judge_mod.parse("looks real to me") is None
    assert judge_mod.parse('{"is_real": "yes", "why": "x", "confidence": "high"}') is None
    assert judge_mod.parse('{"is_real": true, "confidence": "high"}') is None
    assert judge_mod.parse('{"is_real": true, "why": "x", "confidence": "certain"}') is None


def test_a_well_formed_answer_is_not_degraded() -> None:
    verdict = judge_mod.judge(FINDING, model="fake",
                              ask=lambda p: '{"is_real": false, "why": "reflection only",'
                                             ' "confidence": "medium"}')
    assert verdict.degraded is False
    assert verdict.is_real is False
    assert verdict.confidence == "medium"
    assert len(verdict.prompt_sha) == 16


def test_prose_is_degraded_rather_than_interpreted() -> None:
    verdict = judge_mod.judge(FINDING, model="fake", ask=lambda p: "It depends.")
    assert verdict.degraded is True
    assert verdict.is_real is None


def test_a_transport_failure_is_degraded_too() -> None:
    def boom(prompt: str) -> str:
        raise OSError("ollama is not running")

    verdict = judge_mod.judge(FINDING, model="fake", ask=boom)
    assert verdict.degraded is True
    assert "OSError" in verdict.detail


def test_annotation_never_raises_a_severity() -> None:
    report = {"findings": [dict(FINDING)]}
    verdict = judge_mod.judge(FINDING, model="fake",
                              ask=lambda p: '{"is_real": true, "why": "real",'
                                             ' "confidence": "high"}')
    out = judge_mod.annotate(report, {FINDING["id"]: verdict}, demote=True)
    assert out["findings"][0]["severity"] == FINDING["severity"]
    assert out["findings"][0]["ai"]["is_real"] is True


def test_demotion_happens_only_when_asked_and_only_downward() -> None:
    verdict = judge_mod.judge(FINDING, model="fake",
                              ask=lambda p: '{"is_real": false, "why": "noise",'
                                             ' "confidence": "high"}')
    kept = judge_mod.annotate({"findings": [dict(FINDING)]}, {FINDING["id"]: verdict})
    assert kept["findings"][0]["severity"] == "low"          # not demoted by default
    demoted = judge_mod.annotate({"findings": [dict(FINDING)]},
                                 {FINDING["id"]: verdict}, demote=True)
    assert demoted["findings"][0]["severity"] == "info"
    assert demoted.get("ai_demoted") == 1


def test_a_degraded_verdict_never_demotes() -> None:
    degraded = judge_mod.Verdict(degraded=True)
    out = judge_mod.annotate({"findings": [dict(FINDING)]},
                             {FINDING["id"]: degraded}, demote=True)
    assert out["findings"][0]["severity"] == "low"


def test_the_verdict_records_model_and_prompt_digest() -> None:
    verdict = judge_mod.judge(FINDING, model="qwen2.5:7b",
                              ask=lambda p: '{"is_real": true, "why": "ok",'
                                             ' "confidence": "low"}')
    assert verdict.model == "qwen2.5:7b"
    assert verdict.as_dict()["prompt_sha"] == verdict.prompt_sha
