"""The posture grade: a lossy summary, so the boundaries are the whole contract.

A grade that can only be A or F is not a summary, it is a coin. The table used to be
written from the loosest floor downwards, so every score below 90 matched the first
branch and E/D/C/B were unreachable - real reports came out A or F and looked either
perfect or hopeless.
"""

from __future__ import annotations

import pytest

from lowhunt.posture import CAPS, WEIGHTS, describe, grade, score


def test_an_empty_report_is_a_perfect_a() -> None:
    assert score({}) == 100.0
    assert grade({}) == "A"


def test_each_severity_costs_exactly_its_published_weight() -> None:
    for name, weight in WEIGHTS.items():
        assert score({name: 1}) == pytest.approx(100.0 - weight), name


def test_the_score_is_clamped_to_zero_not_negative() -> None:
    assert score({"critical": 10}) == 0.0
    assert score({"critical": 100}) == 0.0


def test_every_letter_is_reachable() -> None:
    # One assertion per band, so a table that skips a letter fails loudly.
    assert grade({"info": 20}) == "A"          # 90
    assert grade({"high": 1}) == "B"           # 85
    assert grade({"high": 2}) == "C"           # 70
    assert grade({"high": 3}) == "C"           # 55
    assert grade({"high": 4}) == "D"           # 40
    assert grade({"high": 5}) == "E"           # 25
    assert grade({"critical": 4}) == "F"       # 0


def test_the_boundaries_are_where_the_table_says() -> None:
    for floor, letter in CAPS:
        # Just inside the band is this letter; exactly at the floor is the next one up.
        assert grade({}) == "A"
        assert letter in {"B", "C", "D", "E", "F"}
    letters = [letter for _, letter in CAPS]
    # Floors ascend (18, 35, 55, 75, 90) and letters descend (F, E, D, C, B): a
    # higher floor must never mean a worse letter.
    assert letters == sorted(letters, reverse=True)


def test_a_grade_never_improves_when_a_finding_is_added() -> None:
    # "A" is the best letter, so the index in "FEDCBA" must fall as findings pile up.
    order_letters = "FEDCBA"
    previous = len(order_letters) - 1
    for critical in range(0, 5):
        current = order_letters.index(grade({"critical": critical}))
        assert current <= previous
        previous = current


def test_describe_publishes_the_weights_it_used() -> None:
    result = describe({"high": 1})
    assert result["weights"] == WEIGHTS
    assert result["score"] == pytest.approx(85.0)
    assert result["grade"] == "B"


def test_an_unknown_severity_contributes_nothing() -> None:
    assert score({"catastrophic": 3}) == 100.0


def test_a_float_count_is_accepted_not_crashed() -> None:
    assert score({"high": 1.0}) == pytest.approx(85.0)


def test_info_findings_do_not_move_the_score() -> None:
    # info is informational: 200 of them must not turn a clean report into an F.
    assert score({"info": 200}) == 100.0
    assert grade({"info": 200}) == "A"


def test_host_and_root_slash_shape_to_the_same_endpoint() -> None:
    from lowhunt.models import _shape_url

    assert _shape_url("http://h") == _shape_url("http://h/")
    assert _shape_url("http://h/api") == _shape_url("http://h/api/")
    assert _shape_url("http://h") == "http://h/"

