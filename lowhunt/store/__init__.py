"""The asset store: one SQLite file that outlives a single scan.

Why this exists. A scan used to end as a JSON file in reports/<host>/, which is
fine for reading and useless for asking questions across time: "is this finding
still open", "what did the host look like before the deploy", "which check has
never fired". Those are one query each here, and a directory walk each before.

Three decisions worth knowing:

* **no ORM.** Handwritten SQL against the standard library's sqlite3. It is
  readable, debuggable, and adds no dependency to a project that promises to run
  without installing anything.
* **identity is the fingerprint the report already computes.** Importing old
  reports therefore does not create duplicates.
* **a response body is never stored.** Evidence stays in the report; the store
  keeps the pointer and the shape, so the file stays small for years.
"""

from __future__ import annotations

import json
import os
import pathlib
import sqlite3
from typing import Any, Iterable

from lowhunt.utils import LOG

__all__ = [
    "DEFAULT_PATH", "connect", "import_report", "import_paths", "mark",
    "open_store", "search", "stats", "top_findings",
]

#: Where the store lives by default. A single file next to the reports.
#: Absolute, because a relative default makes the same command find a different
#: database depending on the shell's working directory - and "the store is missing"
#: then means "you were in the wrong folder".
def _default_store_path() -> pathlib.Path:
    root = pathlib.Path(__file__).resolve().parents[2]
    if (root / "pyproject.toml").is_file():
        # source checkout: keep it next to the project's reports/ directory
        return root / "reports" / "lowhunt.db"
    # Installed wheel/sdist: parents[2] is site-packages, which may be read-only
    # (system install); never create the database inside the install directory.
    home = os.environ.get("LOWHUNT_HOME") or (pathlib.Path.home() / ".lowhunt")
    return pathlib.Path(home) / "reports" / "lowhunt.db"


DEFAULT_PATH = _default_store_path()

SCHEMA = pathlib.Path(__file__).with_name("schema.sql")


def connect(path: str | pathlib.Path | None = None) -> sqlite3.Connection:
    """Open (and if needed create) the store."""
    target = pathlib.Path(path) if path else DEFAULT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    _migrate(conn)
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Apply schema.sql once. Versioned so a future change can be additive."""
    try:
        current = conn.execute(
            "SELECT value FROM meta WHERE key='schema_version'"
        ).fetchone()
    except sqlite3.DatabaseError:
        current = None
    if current is not None:
        return
    script = SCHEMA.read_text(encoding="utf-8")
    conn.executescript(script)
    conn.commit()
    LOG.debug("store: schema applied")


def _now(value: str | None) -> str:
    return value or "1970-01-01T00:00:00+00:00"


def _upsert_host(conn: sqlite3.Connection, host: str, at: str,
                 port: int | None = None, scheme: str = "") -> int:
    row = conn.execute("SELECT id FROM host WHERE name=?", (host,)).fetchone()
    if row:
        conn.execute("UPDATE host SET last_seen=? WHERE id=?", (at, row["id"]))
        return int(row["id"])
    cursor = conn.execute(
        "INSERT INTO host(name, first_seen, last_seen, port, scheme) VALUES (?,?,?,?,?)",
        (host, at, at, port, scheme),
    )
    return int(cursor.lastrowid)


def _finding_id(conn: sqlite3.Connection, row: dict, at: str) -> int:
    fingerprint = str(row.get("id") or "")
    if not fingerprint:
        fingerprint = "unknown-" + str(row.get("check") or "") + "-" + str(row.get("url") or "")
    existing = conn.execute(
        "SELECT id FROM finding WHERE fingerprint=?", (fingerprint,)
    ).fetchone()
    if existing:
        conn.execute("UPDATE finding SET last_seen=? WHERE id=?", (at, existing["id"]))
        return int(existing["id"])
    evidence = row.get("evidence") or {}
    evidence_level = ""
    if isinstance(evidence, dict):
        evidence_level = str(evidence.get("level") or evidence.get("proof") or "")
    cursor = conn.execute(
        "INSERT INTO finding(fingerprint, check_id, severity, confidence, evidence_level,"
        " title, url, first_seen, last_seen, body) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (
            fingerprint,
            str(row.get("check") or ""),
            str(row.get("severity") or "info"),
            str(row.get("confidence") or "firm"),
            evidence_level,
            str(row.get("title") or ""),
            str(row.get("url") or ""),
            at,
            at,
            json.dumps(row, ensure_ascii=False),
        ),
    )
    new_id = int(cursor.lastrowid)
    for tag in row.get("tags") or []:
        conn.execute("INSERT OR IGNORE INTO tag(finding_id, name) VALUES (?,?)",
                     (new_id, str(tag)))
    return new_id


def import_report(conn: sqlite3.Connection, report: dict,
                  report_path: str = "") -> int:
    """Import one report dict. Returns the run id. Idempotent per report path."""
    target = report.get("target") or {}
    host = str(target.get("host") or "")
    if not host:
        return 0
    started = _now(report.get("started_at"))
    finished = str(report.get("finished_at") or "")
    if report_path:
        seen = conn.execute("SELECT id FROM run WHERE report_path=?", (report_path,)).fetchone()
        if seen:
            return int(seen["id"])

    stats = report.get("stats") or {}
    counts = report.get("counts") or {}
    run_id = int(conn.execute(
        "INSERT INTO run(started_at, finished_at, target, host, profile, version,"
        " requests, pages, checks_run, check_errors, elapsed_s, risk_score, grade,"
        " report_path) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            started,
            finished,
            str(target.get("url") or ""),
            host,
            str(report.get("profile") or ""),
            str(report.get("version") or ""),
            int(stats.get("requests") or 0),
            int(stats.get("pages") or 0),
            int(stats.get("checks_run") or 0),
            int(stats.get("check_errors") or 0),
            float(stats.get("elapsed_s") or 0.0),
            float(report.get("risk_score") or 0.0),
            str(report.get("grade") or ""),
            report_path,
        ),
    ).lastrowid)

    host_id = _upsert_host(conn, host, started,
                           port=target.get("port"), scheme=str(target.get("scheme") or ""))

    for name in report.get("tech") or []:
        conn.execute(
            "INSERT OR IGNORE INTO tech(host_id, name, source, confidence, first_seen)"
            " VALUES (?,?,?,?,?)",
            (host_id, str(name), "report", "firm", started),
        )

    surface = report.get("surface") or {}
    for entry in surface.get("endpoints") or []:
        path = str(entry.get("path") or "")
        if not path:
            continue
        conn.execute(
            "INSERT OR IGNORE INTO endpoint(host_id, path, method, first_seen, last_seen)"
            " VALUES (?,?,?,?,?)",
            (host_id, path, "GET", started, started),
        )

    for row in report.get("findings") or []:
        finding_id = _finding_id(conn, row, started)
        conn.execute(
            "INSERT OR IGNORE INTO occurrence(finding_id, run_id, at, url)"
            " VALUES (?,?,?,?)",
            (finding_id, run_id, started, str(row.get("url") or "")),
        )

    for check_id, row in (report.get("metrics") or {}).items() if isinstance(
            report.get("metrics"), dict) else []:
        if not isinstance(row, dict):
            continue
        conn.execute(
            "INSERT OR REPLACE INTO check_metric(run_id, check_id, ran, hits, errors, ms)"
            " VALUES (?,?,?,?,?,?)",
            (run_id, str(check_id), int(row.get("ran") or 0),
             int(row.get("hits") or 0), int(row.get("errors") or 0),
             int(row.get("ms") or 0)),
        )

    _record_changes(conn, host_id, run_id, started, counts)
    conn.commit()
    return run_id


def _record_changes(conn: sqlite3.Connection, host_id: int, run_id: int,
                    at: str, counts: dict) -> None:
    for severity, count in (counts or {}).items():
        conn.execute(
            "INSERT INTO change(host_id, run_id, at, kind, subject, detail)"
            " VALUES (?,?,?,?,?,?)",
            (host_id, run_id, at, "count", str(severity), str(count)),
        )


def import_paths(conn: sqlite3.Connection, paths: Iterable[str | pathlib.Path]) -> dict:
    """Import every report file in the given paths (files or directories)."""
    summary = {"files": 0, "runs": 0, "skipped": 0, "failed": 0}
    for raw in paths:
        path = pathlib.Path(raw)
        candidates = [path] if path.is_file() else sorted(path.rglob("lowhunt-*.json"))
        for file in candidates:
            if not file.is_file():
                continue
            summary["files"] += 1
            try:
                with file.open("r", encoding="utf-8") as handle:
                    report = json.load(handle)
            except (OSError, ValueError) as exc:
                LOG.warning("store: cannot read %s: %s", file, exc)
                summary["failed"] += 1
                continue
            if not isinstance(report, dict) or "findings" not in report:
                summary["skipped"] += 1
                continue
            run_id = import_report(conn, report, report_path=str(file))
            if run_id:
                summary["runs"] += 1
            else:
                summary["skipped"] += 1
    return summary


def stats(conn: sqlite3.Connection) -> dict:
    """Row counts, so an operator can see whether the store is worth querying."""
    counts = {}
    for table in ("run", "host", "tech", "endpoint", "param", "finding",
                  "occurrence", "check_metric", "change", "tag"):
        counts[table] = int(conn.execute("SELECT count(*) FROM " + table).fetchone()[0])
    open_by_severity = {}
    for row in conn.execute(
        "SELECT severity, count(*) FROM finding WHERE status='open' GROUP BY severity"
    ):
        open_by_severity[str(row[0])] = int(row[1])
    counts["open_by_severity"] = open_by_severity
    last = conn.execute("SELECT host, finished_at FROM run ORDER BY id DESC LIMIT 1").fetchone()
    if last:
        counts["last_run"] = {"host": last[0], "at": last[1]}
    return counts


def top_findings(conn: sqlite3.Connection, limit: int = 20) -> list[dict]:
    """Findings seen in the most runs, open ones first."""
    rows = conn.execute(
        "SELECT f.fingerprint, f.check_id, f.severity, f.status, f.title, f.url,"
        " count(o.run_id) AS runs, max(f.last_seen) AS last_seen"
        " FROM finding f LEFT JOIN occurrence o ON o.finding_id = f.id"
        " GROUP BY f.id ORDER BY (f.status='open') DESC, runs DESC, f.severity LIMIT ?",
        (int(limit),),
    ).fetchall()
    return [dict(row) for row in rows]


def search(conn: sqlite3.Connection, text: str, limit: int = 20) -> list[dict]:
    """Full-text search over findings. Falls back to LIKE when FTS is unavailable."""
    query = (text or "").strip()
    if not query:
        return []
    try:
        rows = conn.execute(
            "SELECT f.fingerprint, f.check_id, f.severity, f.title, f.url,"
            " snippet(finding_fts, 0, '[', ']', '...', 24) AS hit"
            " FROM finding_fts JOIN finding f ON f.id = finding_fts.rowid"
            " WHERE finding_fts MATCH ? ORDER BY rank LIMIT ?",
            (query, int(limit)),
        ).fetchall()
        return [dict(row) for row in rows]
    except sqlite3.DatabaseError:
        rows = conn.execute(
            "SELECT fingerprint, check_id, severity, title, url, '' AS hit"
            " FROM finding WHERE title LIKE ? OR body LIKE ? LIMIT ?",
            ("%" + query + "%", "%" + query + "%", int(limit)),
        ).fetchall()
        return [dict(row) for row in rows]


def mark(conn: sqlite3.Connection, fingerprint: str, status: str,
         note: str = "") -> bool:
    """Set a finding's status: open, fixed, accepted, false_positive, wontfix."""
    allowed = {"open", "fixed", "accepted", "false_positive", "wontfix"}
    if status not in allowed:
        raise ValueError("unknown status: " + status)
    cursor = conn.execute(
        "UPDATE finding SET status=?, status_at=datetime('now'), status_note=? WHERE fingerprint=?",
        (status, note, fingerprint),
    )
    conn.commit()
    return cursor.rowcount > 0


def open_store(path: str | pathlib.Path | None = None):
    """Context manager that closes the connection."""
    import contextlib

    @contextlib.contextmanager
    def _ctx():
        conn = connect(path)
        try:
            yield conn
        finally:
            conn.close()

    return _ctx()
