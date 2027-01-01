"""Proof that a fix worked (F5).

A plan is a hypothesis. Verification is the experiment: run the checks the plan
claimed to silence and report which ones actually went quiet. A check that still
fires is the useful half of the answer - the patch went to the wrong place, or
this finding was never the one we thought it was.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Verification:
    before: dict[str, int] = field(default_factory=dict)
    after: dict[str, int] = field(default_factory=dict)

    def add_before(self, check_id: str, count: int) -> None:
        self.before[check_id] = count

    def add_after(self, check_id: str, count: int) -> None:
        self.after[check_id] = count

    @property
    def silenced(self) -> list[str]:
        return sorted(cid for cid in self.before
                      if self.before[cid] > 0 and self.after.get(cid, 0) == 0)

    @property
    def persisting(self) -> list[str]:
        return sorted(cid for cid in self.before if self.after.get(cid, 0) > 0)

    def as_dict(self) -> dict[str, object]:
        return {"silenced": self.silenced, "persisting": self.persisting,
                "before": self.before, "after": self.after}


def verify(plan, before_counts: dict[str, int], after_counts: dict[str, int]) -> Verification:
    """Compare the counts the plan promised to change with what actually happened."""
    result = Verification()
    for check_id in getattr(plan, "silences", ()):
        result.add_before(check_id, int(before_counts.get(check_id, 0)))
        result.add_after(check_id, int(after_counts.get(check_id, 0)))
    return result


__all__ = ["Verification", "verify"]