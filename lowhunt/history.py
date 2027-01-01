"""The three questions an operator actually asks about a findings store.

    what is still open and older than N days?      stale
    what appeared since the last time I looked?     new
    what did I fix that came back?                  regressed

All three are answerable from data the store already holds - first_seen, last_seen,
status, status_at and the occurrence rows - so none of them needs the network, a model,
or a re-scan. That is the point: the value is already recorded, and the only thing
missing was a way to ask.

The queries are deliberately literal. "Regressed" means the database can see the finding
again after the moment it was marked fixed; it does not guess whether somebody reopened
it on purpose.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

__all__ = ["Item", "stale", "recent", "regressed", "summary"]

_COLUMNS = ("f.fingerprint, f.check_id, f.severity, f.url, f.title, f.status,"
            " f.first_seen, f.last_seen, f.status_at")


@dataclass(frozen=True)
class Item:
    fingerprint: str
    check_id: str
    severity: str
    url: str
    title: str
    status: str
    first_seen: str
    last_seen: str
    age_days: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {"fingerprint": self.fingerprint, "check": self.check_id,
                "severity": self.severity, "url": self.url, "title": self.title,
                "status": self.status, "first_seen": self.first_seen,
                "last_seen": self.last_seen, "age_days": self.age_days}


def _parse(text: str) -> datetime | None:
    value = (text or "").strip()
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _age(first_seen: str, now: datetime) -> int:
    moment = _parse(first_seen)
    if moment is None:
        return 0
    return max(0, int((now - moment).total_seconds() // 86400))


def _rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
    try:
        return list(conn.execute(sql, params))
    except sqlite3.Error:
        return []


def stale(conn: sqlite3.Connection, days: int = 30, *, limit: int = 50) -> list[Item]:
    """Open findings whose first sighting is older than the threshold."""
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=max(0, days))).isoformat(timespec="seconds")
    rows = _rows(conn, "SELECT " + _COLUMNS + " FROM finding f"
                       " WHERE f.status='open' AND f.first_seen <= ?"
                       " ORDER BY f.first_seen ASC LIMIT ?", (cutoff, limit))
    return [Item(row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
                 _age(row[6], now)) for row in rows]


def recent(conn: sqlite3.Connection, days: int = 7, *, limit: int = 50) -> list[Item]:
    """Findings first seen inside the window - what changed since last time."""
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=max(0, days))).isoformat(timespec="seconds")
    rows = _rows(conn, "SELECT " + _COLUMNS + " FROM finding f"
                       " WHERE f.first_seen >= ?"
                       " ORDER BY f.first_seen DESC LIMIT ?", (cutoff, limit))
    return [Item(row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
                 _age(row[6], now)) for row in rows]


def regressed(conn: sqlite3.Connection, *, limit: int = 50) -> list[Item]:
    """Marked fixed, then seen again afterwards. The occurrence rows prove the order."""
    rows = _rows(conn, "SELECT " + _COLUMNS + " FROM finding f"
                       " WHERE f.status='fixed' AND f.status_at IS NOT NULL"
                       "   AND EXISTS (SELECT 1 FROM occurrence o WHERE o.finding_id=f.id"
                       "               AND o.at > f.status_at)"
                       " ORDER BY f.status_at DESC LIMIT ?", (limit,))
    now = datetime.now(timezone.utc)
    return [Item(row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
                 _age(row[6], now)) for row in rows]


def summary(conn: sqlite3.Connection, *, days: int = 30) -> dict[str, Any]:
    """Counts only, so a dashboard does not need to page through rows."""
    return {"stale": len(stale(conn, days, limit=10000)),
            "new": len(recent(conn, 7, limit=10000)),
            "regressed": len(regressed(conn, limit=10000)),
            "days": days}
