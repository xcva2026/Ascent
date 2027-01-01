"""Payload selection follows the detected stack, and says why."""

from __future__ import annotations

import inspect

from lowhunt import payloads as payloads_mod


def test_the_table_names_the_families_it_knows() -> None:
    known = payloads_mod.families()
    assert "ssti" in known and "sqli" in known


def test_a_python_stack_gets_the_jinja_payload_first() -> None:
    rows = payloads_mod.for_tech(["Python", "nginx"], family="ssti")
    assert rows and rows[0].label == "jinja"
    assert rows[0].expression == "{{7*7}}"
    assert "python" in rows[0].reason


def test_a_spring_stack_gets_the_java_payloads() -> None:
    labels = [row.label for row in payloads_mod.for_tech(["Spring", "Java"], family="ssti")]
    assert "spring-el" in labels and "jsp-el" in labels
    assert "jinja" not in labels


def test_an_undetected_stack_gets_the_whole_table() -> None:
    # Narrowing without a signal was measured to lose the Jinja lab: one generic
    # payload is not a scan, it is a guess with a request attached.
    rows = payloads_mod.for_tech([], family="ssti")
    assert len(rows) == len(payloads_mod.TABLE["ssti"])
    assert all("full table" in row.reason for row in rows)


def test_a_matched_payload_always_precedes_a_generic_one() -> None:
    rows = payloads_mod.for_tech(["PHP"], family="ssti")
    labels = [row.label for row in rows]
    assert labels.index("smarty") < labels.index("generic-brace")


def test_an_unknown_family_selects_nothing() -> None:
    assert payloads_mod.for_tech(["php"], family="nosuch") == []


def test_the_explanation_lists_the_expression_and_the_reason() -> None:
    text = payloads_mod.explain(payloads_mod.for_tech(["Python"], family="ssti"))
    assert "{{7*7}}" in text
    assert "matched" in text


def test_selection_sends_nothing() -> None:
    source = inspect.getsource(payloads_mod)
    assert "Finding(" not in source
    assert "transport" not in source
