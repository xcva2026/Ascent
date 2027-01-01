"""Concurrency policy: pushback ratio in, next concurrency out (E5)."""

from __future__ import annotations

from lowhunt import autoscale


def test_heavy_pushback_backs_off():
    value, why = autoscale.adjust(8, requests=100, backpressure=40)
    assert value == 6
    assert "backing off" in why


def test_a_clean_window_raises_the_pool():
    value, why = autoscale.adjust(4, requests=100, backpressure=0)
    assert value == 6
    assert "raising" in why


def test_the_middle_is_left_alone():
    value, why = autoscale.adjust(8, requests=100, backpressure=10)
    assert value == 8
    assert "unchanged" in why


def test_the_floor_and_ceiling_hold():
    assert autoscale.adjust(1, requests=100, backpressure=50)[0] == 1
    assert autoscale.adjust(16, requests=100, backpressure=0)[0] == 16


def test_no_requests_means_no_change():
    assert autoscale.adjust(5, requests=0, backpressure=0)[0] == 5


def test_ratio_is_safe_on_empty_windows():
    assert autoscale.ratio(3, 0) == 0.0
