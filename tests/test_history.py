"""Three literal questions about the store - and only what the data supports."""

from __future__ import annotations

import pathlib
from datetime import datetime, timedelta, timezone

import pytest

from lowhunt import history, store


def _ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


@pytest.fixture()
def conn(tmp_path: pathlib.Path):
    handle = store.connect(str(tmp_path / "h.db"))
    now = _ago(0)
    handle.execute(
        "INSERT INTO run(started_at, finished_at, target, host, profile, version,"
        " requests, pages, checks_run, check_errors, elapsed_s, risk_score, grade,"
        " report_path) VALUES (?,?,'http://h','h','standard',"
        " 'x',1,1,1,0,1,0,'A','r1')", (now, now))
    # Relative timestamps, so the test does not turn into a calendar time bomb.
    rows = (
        ("fpold", "low", "http://h/", _ago(320), "open", None),
        ("fpnew", "medium", "http://h/api", _ago(2), "open", None),
        ("fpreg", "high", "http://h/x", _ago(200), "fixed", _ago(100)),
        ("fpok", "low", "http://h/ok", _ago(200), "accepted", None),
    )
    for fingerprint, severity, url, first, status, status_at in rows:
        handle.execute(
            "INSERT INTO finding(fingerprint, check_id, severity, confidence, url,"
            " title, first_seen, last_seen, status, status_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (fingerprint, "LH-X-001", severity, "firm", url, "t", first, first,
             status, status_at))
    run_id = handle.execute("SELECT id FROM run LIMIT 1").fetchone()[0]
    finding_id = handle.execute(
        "SELECT id FROM finding WHERE fingerprint='fpreg'").fetchone()[0]
    handle.execute("INSERT INTO occurrence(finding_id, run_id, at, url)"
                   " VALUES (?,?,?,?)",
                   (finding_id, run_id, _ago(50), "http://h/x"))
    handle.commit()
    try:
        yield handle
    finally:
        handle.close()


def test_stale_is_open_and_older_than_the_window(conn) -> None:
    assert [row.fingerprint for row in history.stale(conn, 30)] == ["fpold"]


def test_accepted_findings_are_not_stale(conn) -> None:
    assert "fpok" not in [row.fingerprint for row in history.stale(conn, 30)]


def test_new_only_looks_inside_the_window(conn) -> None:
    assert [row.fingerprint for row in history.recent(conn, 10)] == ["fpnew"]
    # 300 days does not reach back 320 days, so fpold stays out.
    assert "fpold" not in [row.fingerprint for row in history.recent(conn, 300)]


def test_regressed_needs_an_occurrence_after_the_fix(conn) -> None:
    assert [row.fingerprint for row in history.regressed(conn)] == ["fpreg"]


def test_a_fixed_finding_without_a_later_sighting_is_not_regressed(conn) -> None:
    conn.execute("DELETE FROM occurrence")
    conn.commit()
    assert history.regressed(conn) == []


def test_the_age_is_reported_in_whole_days(conn) -> None:
    item = history.stale(conn, 30)[0]
    assert item.age_days >= 30
    assert item.as_dict()["age_days"] == item.age_days


def test_summary_counts_without_paging_rows(conn) -> None:
    result = history.summary(conn, days=30)
    assert result["stale"] == 1
    assert result["regressed"] == 1
