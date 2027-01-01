"""Scan planning: order only, never content."""

from __future__ import annotations

from types import SimpleNamespace

from lowhunt import plan


def check(check_id: str) -> SimpleNamespace:
    return SimpleNamespace(meta=SimpleNamespace(id=check_id))


def test_the_named_checks_come_first_and_the_rest_keep_their_order() -> None:
    checks = [check("A"), check("B"), check("C"), check("D")]
    ordered = plan.apply_order(checks, ["C", "A"])
    assert [c.meta.id for c in ordered] == ["C", "A", "B", "D"]


def test_nothing_is_dropped_or_added() -> None:
    checks = [check("A"), check("B"), check("C")]
    ordered = plan.apply_order(checks, ["Z", "B"])
    assert sorted(c.meta.id for c in ordered) == ["A", "B", "C"]
    assert ordered[0].meta.id == "B"


def test_an_empty_plan_is_the_identity() -> None:
    checks = [check("A"), check("B")]
    assert plan.apply_order(checks, []) == checks


def test_unknown_ids_are_dropped_by_the_parser() -> None:
    rows = plan.parse('{"first": ["LH-SST-001", "LH-NOPE-999"]}',
                      available=["LH-SST-001", "LH-HDR-003"])
    assert rows == ["LH-SST-001"]


def test_the_parser_caps_and_deduplicates() -> None:
    payload = '{"first": [' + ", ".join('"C%d"' % i for i in range(20)) + "]}"
    rows = plan.parse(payload, available=["C%d" % i for i in range(20)])
    assert len(rows) == plan.MAX_FIRST
    assert len(set(rows)) == len(rows)


def test_a_prose_answer_plans_nothing() -> None:
    assert plan.parse("run the injection checks first", available=["A"]) == []


def test_no_model_keeps_the_default_order(monkeypatch) -> None:
    monkeypatch.setattr(plan, "ASK", None)
    rows, digest = plan.priorities({"pages": 1}, ["A"], model="fake")
    assert rows == []
    assert len(digest) == 16


def test_the_prompt_states_the_surface_and_the_allowed_ids() -> None:
    prompt = plan.prompt_for({"tech": ["Python"], "params": ["q"]}, ["LH-SST-001"])
    assert "Python" in prompt and "q" in prompt
    assert "LH-SST-001" in prompt
    assert "Only ids from the provided list" in prompt
