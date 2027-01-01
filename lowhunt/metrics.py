"""Per-check cost (E1).

A scan report says "47 findings"; it never said which ten checks spent the
request budget. That is the number an operator needs before turning a knob:
if one check costs 66 requests and finds nothing, it is the first thing to
tune, and no amount of staring at the finding table reveals it.

Recording is deliberately cheap: two counter reads and a dict update. It runs
inside the hot loop of every page check, so it must not allocate on the happy
path beyond the row it updates.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CheckMetric:
    check_id: str
    runs: int
    requests: int
    seconds: float
    findings: int

    def as_dict(self) -> dict[str, object]:
        return {
            "runs": self.runs,
            "requests": self.requests,
            "seconds": round(self.seconds, 4),
            "findings": self.findings,
        }


class CheckMetrics:
    """Accumulate cost per check id."""

    __slots__ = ("_rows",)

    def __init__(self) -> None:
        self._rows: dict[str, list[float]] = {}

    def record(self, check_id: str, *, requests: int, seconds: float, findings: int) -> None:
        row = self._rows.get(check_id)
        if row is None:
            self._rows[check_id] = [1, float(requests), float(seconds), float(findings)]
            return
        row[0] += 1
        row[1] += requests
        row[2] += seconds
        row[3] += findings

    def __len__(self) -> int:
        return len(self._rows)

    def rows(self) -> list[CheckMetric]:
        return [
            CheckMetric(check_id, int(values[0]), int(values[1]), values[2], int(values[3]))
            for check_id, values in self._rows.items()
        ]

    def slowest(self, limit: int = 10) -> list[CheckMetric]:
        return sorted(self.rows(), key=lambda m: (-m.seconds, m.check_id))[:limit]

    def hungriest(self, limit: int = 10) -> list[CheckMetric]:
        return sorted(self.rows(), key=lambda m: (-m.requests, m.check_id))[:limit]

    def as_dict(self) -> dict[str, dict[str, object]]:
        return {row.check_id: row.as_dict() for row in self.rows()}


__all__ = ["CheckMetric", "CheckMetrics"]