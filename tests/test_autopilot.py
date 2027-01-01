"""Autopilot: a bounded loop that can only choose what already exists."""

from __future__ import annotations

import inspect

from lowhunt import autopilot


def test_the_loop_is_bounded_by_design() -> None:
    assert autopilot.MAX_ROUNDS <= 3
    assert autopilot.MAX_PER_ROUND <= 3


def test_ask_next_without_a_model_returns_nothing() -> None:
    rows, digest = autopilot.ask_next({"tech": []}, [], ["LH-XSS-001"], model="fake")
    assert rows == []
    assert len(digest) == 16


def test_ask_next_keeps_only_known_unrun_ids() -> None:
    def ask(prompt: str) -> str:
        return '{"next": ["LH-XSS-001", "LH-NOPE-999", "LH-HDR-003"]}'

    rows, _ = autopilot.ask_next({"tech": ["Python"]}, [],
                                 ["LH-XSS-001", "LH-HDR-003"], model="fake", ask=ask)
    assert rows == ["LH-XSS-001", "LH-HDR-003"]




def test_ask_next_caps_how_many_it_takes() -> None:
    def ask(prompt: str) -> str:
        return '{"next": ["LH-A-001", "LH-B-001", "LH-C-001", "LH-D-001"]}'

    rows, _ = autopilot.ask_next({}, [], ["LH-A-001", "LH-B-001", "LH-C-001", "LH-D-001"],
                                 model="fake", ask=ask)
    assert len(rows) == autopilot.MAX_PER_ROUND


def test_the_prompt_says_only_unrun_ids_are_allowed() -> None:
    captured = {}

    def ask(prompt: str) -> str:
        captured["prompt"] = prompt
        return '{"next": []}'

    autopilot.ask_next({"tech": ["Python"]}, [{"check": "LH-HDR-003"}],
                       ["LH-XSS-001"], model="fake", ask=ask)
    prompt = captured["prompt"]
    assert "Only ids from the unrun list" in prompt
    assert "LH-XSS-001" in prompt
    assert "LH-HDR-003" in prompt          # already-ran list is visible


def test_the_module_can_only_run_existing_checks() -> None:
    source = inspect.getsource(autopilot)
    assert "select(" in source
    assert "Finding(" not in source           # it never makes up findings
