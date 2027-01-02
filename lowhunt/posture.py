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

#: Repeated findings from one check still matter, but they cannot sink a target
#: on their own: after the first finding, each extra one adds this fraction of its
#: weight. Without it a single noisy check reporting 12 rows turned a clean site
#: into an F.
REPEAT_FACTOR = 0.35


def score(counts: dict[str, int]) -> float:
    penalty = sum(WEIGHTS.get(name, 0.0) * int(value) for name, value in counts.items())
    return max(0.0, min(100.0, 100.0 - penalty))


def score_findings(findings: object) -> float:
    """Risk score with diminishing returns per check."""
    by_check: dict[str, list[float]] = {}
    for finding in findings or ():
        check_id = str(getattr(finding, "check_id", "") or "")
        severity = getattr(finding, "severity", None)
        name = getattr(severity, "name", str(severity or "")).lower()
        by_check.setdefault(check_id, []).append(WEIGHTS.get(name, 0.0))
    penalty = 0.0
    for weights in by_check.values():
        if not weights:
            continue
        penalty += weights[0] + REPEAT_FACTOR * sum(weights[1:])
    return max(0.0, min(100.0, 100.0 - penalty))


def _grade_value(value: float) -> str:
    for floor, letter in CAPS:
        if value < floor:
            return letter
    return "A"


def grade(counts: dict[str, int]) -> str:
    return _grade_value(score(counts))


def describe(counts: dict[str, int]) -> dict[str, object]:
    return {"score": round(score(counts), 1), "grade": grade(counts), "weights": WEIGHTS}


def describe_findings(findings: object) -> dict[str, object]:
    value = score_findings(findings)
    return {
        "score": round(value, 1),
        "grade": _grade_value(value),
        "weights": WEIGHTS,
        "repeat_factor": REPEAT_FACTOR,
    }


__all__ = [
    "CAPS",
    "REPEAT_FACTOR",
    "WEIGHTS",
    "describe",
    "describe_findings",
    "grade",
    "score",
    "score_findings",
]
