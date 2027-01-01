"""Posture grade: one letter that answers "how bad is this, roughly".

A grade is a lossy summary, so the weights are published and the arithmetic is
four lines - a reader can disagree with the number instead of guessing at it.
It is intentionally NOT a CVSS substitute: the finding table is the evidence, the
grade only orders targets in a batch view.
"""

from __future__ import annotations

WEIGHTS = {"critical": 25.0, "high": 15.0, "medium": 6.0, "low": 2.0, "info": 0.0}

#: Ascending floors: the first one the score falls below decides the letter, and
#: anything at or above 90 is an A. The table used to be written the other way round
#: (90 first, then 75...), which made the first branch swallow every score under 90 -
#: so E/D/C/B were unreachable and every real report came out A or F.
CAPS = ((18, "F"), (35, "E"), (55, "D"), (75, "C"), (90, "B"))


def score(counts: dict[str, int]) -> float:
    penalty = sum(WEIGHTS.get(name, 0.0) * int(value) for name, value in counts.items())
    return max(0.0, min(100.0, 100.0 - penalty))


def grade(counts: dict[str, int]) -> str:
    value = score(counts)
    for floor, letter in CAPS:
        if value < floor:
            return letter
    return "A"


def describe(counts: dict[str, int]) -> dict[str, object]:
    return {"score": round(score(counts), 1), "grade": grade(counts), "weights": WEIGHTS}


__all__ = ["WEIGHTS", "describe", "grade", "score"]
