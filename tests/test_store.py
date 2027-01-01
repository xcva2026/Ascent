"""The asset store: identity across runs, and a query that answers a question.

The tests build their own store in a temp directory and feed it report dicts, so
they do not depend on the generated knowledge base or on any file in reports/.
"""

from __future__ import annotations

import json

from lowhunt import store


def _report(**overrides) -> dict:
    report = {
        "tool": "lowhunt",
        "version": "1.0.0b2-500",
        "target": {"url": "http://example.test", "host": "example.test",
                   "scheme": "http", "port": 80},
        "started_at": "2026-12-12T01:00:00+00:00",
        "finished_at": "2026-12-12T01:00:05+00:00",
        "stats": {"requests": 10, "pages": 3, "checks_run": 100,
                  "check_errors": 0, "elapsed_s": 5.0},
        "counts": {"high": 1, "medium": 0, "low": 0, "info": 0},
        "risk_score": 12.5,
        "grade": "C",
        "tech": ["PHP"],
        "surface": {"endpoints": [{"path": "/"}, {"path": "/search?q=1"}]},
        "findings": [{
            "id": "abc123abc123abc1",
            "check": "LH-SQL-001",
            "title": "SQL injection in q",
            "severity": "high",
            "confidence": "confirmed",
            "url": "http://example.test/search?q=1",
            "summary": "a quote produced a SQLite error",
            "tags": ["sqli", "injection"],
            "evidence": {"proof": "differential"},
        }],
        "metrics": {"LH-SQL-001": {"ran": 1, "hits": 1, "errors": 0, "ms": 12}},
    }
    report.update(overrides)
    return report


def test_connect_creates_the_schema(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        names = [row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
        for table in ("run", "host", "tech", "endpoint", "param", "finding",
                      "occurrence", "check_metric", "response_cache", "kb_cache",
                      "change", "tag", "cwe", "owasp", "meta"):
            assert table in names, table + " is missing"
        assert "finding_fts" in names
    finally:
        conn.close()


def test_import_a_report_records_the_run_and_the_finding(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        run_id = store.import_report(conn, _report())
        assert run_id > 0
        row = conn.execute("SELECT host, requests FROM run WHERE id=?", (run_id,)).fetchone()
        assert row["host"] == "example.test"
        assert row["requests"] == 10
        finding = conn.execute("SELECT check_id, severity FROM finding").fetchone()
        assert finding["check_id"] == "LH-SQL-001"
        assert finding["severity"] == "high"
        tags = [r[0] for r in conn.execute("SELECT name FROM tag ORDER BY name")]
        assert tags == ["injection", "sqli"]
    finally:
        conn.close()


def test_the_same_report_path_is_imported_once(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        first = store.import_report(conn, _report(), report_path="a.json")
        second = store.import_report(conn, _report(), report_path="a.json")
        assert first == second
        assert conn.execute("SELECT count(*) FROM run").fetchone()[0] == 1
    finally:
        conn.close()


def test_a_second_run_adds_an_occurrence_not_a_duplicate_finding(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report(), report_path="a.json")
        store.import_report(conn, _report(
            started_at="2026-12-13T01:00:00+00:00"), report_path="b.json")
        assert conn.execute("SELECT count(*) FROM run").fetchone()[0] == 2
        assert conn.execute("SELECT count(*) FROM finding").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM occurrence").fetchone()[0] == 2
    finally:
        conn.close()


def test_host_is_shared_across_runs(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report(), report_path="a.json")
        store.import_report(conn, _report(), report_path="b.json")
        assert conn.execute("SELECT count(*) FROM host").fetchone()[0] == 1
    finally:
        conn.close()


def test_mark_changes_the_status(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report())
        assert store.mark(conn, "abc123abc123abc1", "false_positive", "CDN header")
        row = conn.execute("SELECT status, status_note FROM finding").fetchone()
        assert row["status"] == "false_positive"
        assert row["status_note"] == "CDN header"
        assert store.mark(conn, "nosuchfingerprint", "fixed") is False
    finally:
        conn.close()


def test_mark_rejects_an_unknown_status(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report())
        try:
            store.mark(conn, "abc123abc123abc1", "banana")
        except ValueError as exc:
            assert "banana" in str(exc)
        else:
            raise AssertionError("an unknown status must raise")
    finally:
        conn.close()


def test_search_finds_a_finding_by_title_and_check_id(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report())
        by_title = store.search(conn, "injection")
        assert by_title and by_title[0]["check_id"] == "LH-SQL-001"
        by_id = store.search(conn, "LH-SQL-001")
        assert by_id and by_id[0]["check_id"] == "LH-SQL-001"
        assert store.search(conn, "nothing-matches-this") == []
    finally:
        conn.close()


def test_stats_counts_what_was_imported(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report())
        report = store.stats(conn)
        assert report["run"] == 1
        assert report["host"] == 1
        assert report["finding"] == 1
        assert report["open_by_severity"] == {"high": 1}
        assert report["last_run"]["host"] == "example.test"
    finally:
        conn.close()


def test_top_findings_puts_open_first_and_counts_runs(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        store.import_report(conn, _report(), report_path="a.json")
        store.import_report(conn, _report(), report_path="b.json")
        rows = store.top_findings(conn, limit=5)
        assert rows[0]["status"] == "open"
        assert rows[0]["runs"] == 2
    finally:
        conn.close()


def test_import_paths_reads_a_directory(tmp_path):
    reports = tmp_path / "reports" / "example.test"
    reports.mkdir(parents=True)
    (reports / "lowhunt-example.test-1.json").write_text(
        json.dumps(_report()), encoding="utf-8")
    (reports / "notes.txt").write_text("ignored", encoding="utf-8")
    conn = store.connect(tmp_path / "store.db")
    try:
        summary = store.import_paths(conn, [tmp_path / "reports"])
        assert summary["runs"] == 1
        assert summary["failed"] == 0
    finally:
        conn.close()


def test_import_paths_survives_a_broken_file(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    (reports / "lowhunt-broken-1.json").write_text("{not json", encoding="utf-8")
    conn = store.connect(tmp_path / "store.db")
    try:
        summary = store.import_paths(conn, [reports])
        assert summary["failed"] == 1
        assert summary["runs"] == 0
    finally:
        conn.close()


def test_import_rejects_a_report_without_a_host(tmp_path):
    conn = store.connect(tmp_path / "store.db")
    try:
        assert store.import_report(conn, {"target": {}, "findings": []}) == 0
        assert conn.execute("SELECT count(*) FROM run").fetchone()[0] == 0
    finally:
        conn.close()
