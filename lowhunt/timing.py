"""Timing side channel: deciding whether a delay is real (roadmap A4).

Time-based injection is the one detection that can hang a scan, and a false
positive is a finding nobody can reproduce. So this module owns only what can be
decided offline - the statistics - and the check that uses it decides when to
spend the seconds.

Two conditions, both required: the injected median must clear an absolute floor
and a ratio against the baseline. Either one alone lies. A 3ms baseline turning
into 400ms is a 133x ratio and still jitter; a 2400ms response against a 1800ms
baseline is a slow server, not a sleep().
"""

from __future__ import annotations

import statistics

FLOOR_MS = 1500.0
RATIO = 2.5
SAMPLES = 3


def median(values) -> float:
    clean = [float(value) for value in values if value is not None]
    return float(statistics.median(clean)) if clean else 0.0


def verdict(baseline_ms, injected_ms, *, floor_ms: float = FLOOR_MS,
            ratio: float = RATIO):
    """(delayed, why) - the pair a finding should carry."""
    base = median(baseline_ms)
    slow = median(injected_ms)
    if base <= 0 or slow <= 0:
        return False, "no timing sample: silence is not a delay"
    if slow < floor_ms:
        return False, "injected median %.0fms is under the %.0fms floor; jitter" % (slow, floor_ms)
    if slow < base * ratio:
        return False, ("injected median %.0fms is only %.1fx the baseline; under the %.1fx ratio"
                       % (slow, slow / base, ratio))
    return True, "injected median %.0fms vs baseline %.0fms (%.1fx)" % (slow, base, slow / base)


__all__ = ["FLOOR_MS", "RATIO", "SAMPLES", "median", "verdict"]
