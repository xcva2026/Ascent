"""Auditing a check against its own words: claims, never edits."""

from __future__ import annotations

import inspect

from lowhunt import audit

SOURCE = "def f():\n    \"\"\"only sends GET\"\"\"\n    return 1\n"


def test_a_well_formed_claim_is_kept() -> None:
    rows = audit.parse('{"claims": [{"line": 2, "claim": "docstring promises GET only",'
                       ' "why": "the code posts"}]}', line_count=3)
    assert rows == [audit.Claim(line=2, claim="docstring promises GET only",
                                why="the code posts")]


def test_prose_and_wrong_shapes_are_dropped() -> None:
    assert audit.parse("It looks fine to me") == []
    assert audit.parse('{"claims": "none"}') == []
    assert audit.parse('{"claims": [{"line": "two", "claim": "a", "why": "b"}]}') == []
    assert audit.parse('{"claims": [{"line": 1, "claim": "", "why": "b"}]}') == []


def test_a_line_outside_the_file_is_dropped() -> None:
    rows = audit.parse('{"claims": [{"line": 900, "claim": "a", "why": "b"}]}',
                       line_count=10)
    assert rows == []


def test_the_schema_template_does_not_count_as_a_claim() -> None:
    # Observed once: the model echoed the example ("says X / does Y") back.
    rows = audit.parse('{"claims": [{"line": 1, "claim": "the docstring says X",'
                       ' "why": "the code does Y"}]}')
    assert rows == []


def test_claims_are_capped() -> None:
    rows = ['{"line": 1, "claim": "c%d", "why": "w%d"}' % (i, i) for i in range(20)]
    payload = '{"claims": [' + ", ".join(rows) + ']}'
    parsed = audit.parse(payload)
    assert len(parsed) == audit.MAX_CLAIMS


def test_an_empty_answer_is_a_normal_outcome() -> None:
    claims, digest = audit.audit(SOURCE, path="x.py", model="fake",
                                 ask=lambda prompt: '{"claims": []}')
    assert claims == []
    assert len(digest) == 16


def test_a_missing_model_says_nothing_rather_than_guessing() -> None:
    def boom(prompt: str) -> str:
        raise OSError("ollama is down")

    claims, digest = audit.audit(SOURCE, path="x.py", model="fake", ask=boom)
    assert claims == [] and len(digest) == 16


def test_the_module_cannot_edit_a_file() -> None:
    source = inspect.getsource(audit)
    assert "open(" not in source.replace("prompt_for(", "")
    assert "write(" not in source
