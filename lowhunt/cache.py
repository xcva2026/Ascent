"""A response cache that outlives the process.

The in-memory cache dies with the scan; this one does not. Without it a repeat scan
re-fetches every page, which makes "scan again after a change and show me what moved"
a full scan instead of a diff.

Three rules keep it honest:

* only idempotent reads are cached - a POST is never served from disk, because a
  cached POST answer is a lie about what the server just did;
* every entry carries its fetch time, so a caller that wants reuse passes an explicit
  ttl and nobody silently reads yesterday's page today;
* bodies live in files keyed by sha256 - the database stays small, and a body that
  fails its own hash check is dropped rather than served.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from lowhunt.transport import Headers, RequestRecord, Snapshot

__all__ = ["DiskCache"]

#: Bodies bigger than this are not worth a file; the request will simply be repeated.
MAX_BODY = 512 * 1024

#: Never cache these: a mutation replayed from disk would be a false statement.
UNCACHEABLE = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


@dataclass
class DiskCache:
    """A small wrapper over the response_cache table plus a body directory."""

    path: str
    ttl: float = 0.0

    def __post_init__(self) -> None:
        self._root = Path(self.path).resolve().parent / "cache-bodies"
        self._root.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, timeout=5.0)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._ensure_table()
        self.written = 0
        self.read = 0

    def _ensure_table(self) -> None:
        """The table normally comes from store.schema; create it if run alone."""
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS response_cache ("
            " key TEXT PRIMARY KEY, method TEXT NOT NULL, url TEXT NOT NULL,"
            " status INTEGER, headers TEXT, body_sha TEXT, body_path TEXT,"
            " bytes INTEGER, fetched_at TEXT NOT NULL, expires_at TEXT NOT NULL,"
            " identity TEXT)"
        )
        self._db.commit()

    @staticmethod
    def _key(method: str, url: str, body: str | None) -> str:
        digest = hashlib.sha256((body or "").encode("utf-8")).hexdigest()[:16]
        return "%s %s %s" % (method.upper(), url, digest)

    def _expiry(self) -> str:
        return _iso(_now() + timedelta(seconds=max(0.0, float(self.ttl))))

    def get(self, method: str, url: str, body: str | None = None) -> Snapshot | None:
        """A stored response, or None when missing, stale or unreadable."""
        if method.upper() in UNCACHEABLE:
            return None
        row = self._db.execute(
            "SELECT status, headers, body_sha, body_path, expires_at FROM response_cache"
            " WHERE key = ?", (self._key(method, url, body),)).fetchone()
        if row is None:
            return None
        status, headers_raw, body_sha, body_path, expires_at = row
        try:
            expiry = datetime.fromisoformat(str(expires_at))
        except ValueError:
            return None
        if expiry <= _now():
            return None
        try:
            payload = Path(str(body_path)).read_bytes()
        except OSError:
            return None
        if hashlib.sha256(payload).hexdigest() != body_sha:
            self._db.execute("DELETE FROM response_cache WHERE key = ?",
                             (self._key(method, url, body),))
            self._db.commit()
            return None
        try:
            pairs = list((json.loads(str(headers_raw or "{}")) or {}).items())
            headers = Headers([(str(k), str(v)) for k, v in pairs])
        except (TypeError, ValueError, AttributeError):
            headers = Headers()
        self.read += 1
        return Snapshot(
            request=RequestRecord(method=method.upper(), url=url, body=body),
            status=int(status or 0),
            headers=headers,
            body=payload,
            elapsed_ms=0.0,
            tags=("disk-cache",),
        )

    def put(self, method: str, url: str, body: str | None, snapshot: Snapshot) -> bool:
        """Store a successful read. Returns whether it was worth storing."""
        if method.upper() in UNCACHEABLE:
            return False
        if snapshot.error is not None or snapshot.status >= 500:
            return False
        payload = snapshot.body or b""
        if not payload or len(payload) > MAX_BODY or snapshot.truncated:
            return False
        digest = hashlib.sha256(payload).hexdigest()
        target = self._root / (digest + ".body")
        if not target.exists():
            target.write_bytes(payload)
        self._db.execute(
            "INSERT OR REPLACE INTO response_cache"
            " (key, method, url, status, headers, body_sha, body_path, bytes,"
            "  fetched_at, expires_at, identity)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (self._key(method, url, body), method.upper(), url, snapshot.status,
             json.dumps(snapshot.headers.to_dict(), ensure_ascii=False), digest,
             str(target), len(payload), _iso(_now()), self._expiry(), None))
        self._db.commit()
        self.written += 1
        return True

    def stats(self) -> dict[str, Any]:
        total = self._db.execute("SELECT COUNT(*) FROM response_cache").fetchone()
        return {"entries": int(total[0]) if total else 0,
                "written": self.written, "read": self.read, "ttl": self.ttl}

    def clear(self) -> int:
        cursor = self._db.execute("DELETE FROM response_cache")
        self._db.commit()
        return int(cursor.rowcount or 0)

    def close(self) -> None:
        self._db.close()
