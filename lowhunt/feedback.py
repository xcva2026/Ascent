"""Remember what a human decided, and say so on the next run.

A scan that keeps reporting the same three false positives is a scan people stop
reading. The fix is not to quietly drop them - that hides a rule that may be wrong
for other sites - but to carry the decision forward and mark the finding:

* status comes from the operator (false_positive / accepted / wontfix / fixed);
* a marked finding stays in the report, tagged, with the note attached, so the next
  reader sees the human decision instead of re-litigating it;
* nothing is deleted, and the count of what was marked is printed, because a silent
  suppression is indistinguishable from a bug.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Iterable

from lowhunt import store

__all__ = ["Feedback", "MARKED", "STATUSES"]

#: Statuses that mean "a human already looked at this".
MARKED = ("false_positive", "accepted", "wontfix", "fixed")

STATUSES = ("open", "fixed", "accepted", "false_positive", "wontfix")


@dataclass
class Feedback:
    """A thin typed face over the finding status columns."""

    path: str

    def __post_init__(self) -> None:
        self._conn = store.connect(self.path)

    def mark(self, fingerprint: str, status: str, note: str = "") -> bool:
        """Record a decision. Returns False when no such finding is stored."""
        return store.mark(self._conn, fingerprint, status, note)

    def known(self, statuses: Iterable[str] = MARKED) -> dict[str, dict[str, str]]:
        """Every marked finding, keyed by fingerprint."""
        wanted = tuple(statuses) or MARKED
        marks = ",".join("?" * len(wanted))
        rows = self._conn.execute(
            "SELECT fingerprint, status, COALESCE(status_note, '') FROM finding"
            " WHERE status IN (" + marks + ")", wanted).fetchall()
        return {str(row[0]): {"status": str(row[1]), "note": str(row[2])}
                for row in rows}

    def annotate(self, findings: Iterable[Any],
                 statuses: Iterable[str] = MARKED) -> int:
        """Mark matching findings in place. Returns how many matched."""
        known = self.known(statuses)
        if not known:
            return 0
        hits = 0
        for finding in findings:
            entry = known.get(getattr(finding, "fingerprint", ""))
            if entry is None:
                continue
            meta = getattr(finding, "meta", None)
            if isinstance(meta, dict):
                meta["feedback"] = entry
                meta["feedback_suppressed"] = entry["status"] in (
                    "false_positive", "wontfix")
            tags = tuple(getattr(finding, "tags", ()) or ())
            if "known" not in tags:
                finding.tags = tags + ("known",)
            hits += 1
        return hits

    def stats(self) -> dict[str, Any]:
        rows = self._conn.execute(
            "SELECT status, COUNT(*) FROM finding GROUP BY status").fetchall()
        by_status = {str(row[0]): int(row[1]) for row in rows}
        return {"total": sum(by_status.values()), "by_status": by_status,
                "marked": sum(by_status.get(name, 0) for name in MARKED)}

    def close(self) -> None:
        self._conn.close()
