"""Adaptive target concurrency: backpressure decides, not wall clock (E5).

A fixed concurrency cannot know the target is unhappy: 429 and 503 arrive as the
only evidence, and by then a fixed pool keeps hammering. This module turns the
ratio of pushback into a new concurrency - a pure function, so the policy can be
tested without a slow server.

Two dead zones on purpose. Below the low watermark an increase is safe; above the
high watermark the pool halves its step down and keeps going. Between them the
answer is unchanged, because flapping is worse than a slightly wrong number.
"""

from __future__ import annotations

HIGH = 0.25
LOW = 0.02
STEP = 2


def ratio(backpressure: int, requests: int) -> float:
    if requests <= 0:
        return 0.0
    return max(0.0, float(backpressure)) / float(requests)


def adjust(current: int, *, requests: int, backpressure: int,
           floor: int = 1, ceiling: int = 16, step: int = STEP):
    """(concurrency, why) for the next window."""
    value = max(floor, min(ceiling, int(current)))
    rate = ratio(backpressure, requests)
    if requests <= 0:
        return value, "no requests in this window: nothing to react to"
    if rate >= HIGH:
        target = max(floor, value - step)
        if target == value:
            return value, "%.0f%% pushback, already at the floor" % (rate * 100)
        return target, "%.0f%% pushback: backing off to %d" % (rate * 100, target)
    if rate <= LOW:
        target = min(ceiling, value + step)
        if target == value:
            return value, "%.0f%% pushback, already at the ceiling" % (rate * 100)
        return target, "%.0f%% pushback: raising to %d" % (rate * 100, target)
    return value, "%.0f%% pushback: unchanged" % (rate * 100)


__all__ = ["HIGH", "LOW", "STEP", "adjust", "ratio"]
