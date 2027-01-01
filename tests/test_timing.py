"""Timing verdicts: a floor and a ratio, both required (A4).

No sleeping here: the module exists so the decision can be tested without
waiting for a server.
"""

from __future__ import annotations

from lowhunt import timing


def test_a_large_ratio_above_the_floor_is_a_delay():
    delayed, why = timing.verdict([200, 210, 190], [3000, 3100, 2900])
    assert delayed is True
    assert "x" in why


def test_a_huge_ratio_below_the_floor_is_jitter():
    delayed, why = timing.verdict([2, 3, 2], [400, 420, 380])
    assert delayed is False
    assert "floor" in why


def test_a_small_ratio_above_the_floor_is_a_slow_server():
    delayed, why = timing.verdict([1800, 1900, 1850], [2400, 2500, 2450])
    assert delayed is False
    assert "ratio" in why


def test_no_samples_means_no_verdict():
    assert timing.verdict([], [])[0] is False
    assert timing.verdict([100], [])[0] is False


def test_median_ignores_order_and_empty_input():
    assert timing.median([5, 1, 3]) == 3.0
    assert timing.median([]) == 0.0
