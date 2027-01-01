"""Rule health: silence must be visible.

With 8,383 checks and a few dozen proven, a rule that never fires looks exactly like
a rule with nothing to report. These tests pin the arithmetic that separates them:
runs and requests accumulate, hits accumulate, and a check that spent traffic without
a result lands in the stale list sorted by what it cost.
"""

from __future__ import annotations

import json

from lowhunt import rulehealth


class _Finding:
    def __init__(self, check_id: str, title: str = "") -> None:
        self.check_id = check_id
        self.title = title


class _Result:
    def __init__(self, metrics, findings=(), finished_at="2026-12-01T10:00:00+00:00"):
        self.metrics = metrics
        self.findings = list(findings)
        self.finished_at = finished_at


def _metrics(**overrides):
    base = {"runs": 3, "requests": 4, "seconds": 0.5, "findings": 0}
    base.update(overrides)
    return base


def test_a_silent_check_still_gets_a_row():
    result = _Result({"LH-SQL-001": _metrics()})
    rows = rulehealth.summarise(result)
    assert len(rows) == 1
    assert rows[0].check_id == "LH-SQL-001"
    assert rows[0].hits == 0
    assert rows[0].last_hit_at is None


def test_hits_come_from_the_findings_list_not_the_counter():
    result = _Result({"LH-SQL-001": _metrics(findings=0)})
    result.findings = [_Finding("LH-SQL-001", "SQL injection")]
    row = rulehealth.summarise(result)[0]
    assert row.hits == 1
    assert row.name == "SQL injection"
    assert row.last_hit_at == result.finished_at


def test_fold_accumulates_runs_requests_and_hits():
    first = _Result({"LH-XSS-001": _metrics(requests=5)}, [_Finding("LH-XSS-001")])
    second = _Result({"LH-XSS-001": _metrics(requests=7)})
    health = rulehealth.fold([first, second])
    row = health.rows[0]
    assert health.scans == 2
    assert row.runs == 6
    assert row.requests == 12
    assert row.hits == 1
    assert row.hit_rate > 0.16


def test_stale_lists_never_hit_checks_by_cost():
    cheap = rulehealth.CheckHealth("LH-A", runs=5, requests=2)
    pricey = rulehealth.CheckHealth("LH-B", runs=5, requests=40)
    fresh = rulehealth.CheckHealth("LH-C", runs=1, requests=9, hits=1,
                                   last_hit_at="2026-12-04T00:00:00+00:00")
    rows = rulehealth.stale([cheap, pricey, fresh], days=30, now="2026-12-05T00:00:00+00:00")
    assert [row.check_id for row in rows] == ["LH-B", "LH-A"]


def test_stale_includes_checks_whose_last_hit_is_old():
    old = rulehealth.CheckHealth("LH-OLD", hits=2, requests=3,
                                 last_hit_at="2026-01-01T00:00:00+00:00")
    rows = rulehealth.stale([old], days=30, now="2026-12-05T00:00:00+00:00")
    assert [row.check_id for row in rows] == ["LH-OLD"]


def test_load_reads_saved_reports_and_skips_other_json(tmp_path):
    report = {
        "finished_at": "2026-12-01T10:00:00+00:00",
        "metrics": {"LH-SQL-001": _metrics()},"findings": [],
    }
    (tmp_path / "scan.json").write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "other.json").write_text(json.dumps({"hello": 1}), encoding="utf-8")
    health = rulehealth.load([tmp_path])
    assert health.scans == 1
    assert [row.check_id for row in health.rows] == ["LH-SQL-001"]


def test_render_names_the_rollup():
    health = rulehealth.fold([_Result({"LH-SQL-001": _metrics(requests=9)})])
    text = rulehealth.render(health)
    assert "rule health" in text
    assert "never hit" in text
    assert "LH-SQL-001" in text