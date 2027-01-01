"""Rule health now says *how* a silent rule would have to run (HANDOVER P2)."""

from __future__ import annotations

from lowhunt import rulehealth


class Result:
    def __init__(self, metrics, findings=(), finished_at="2026-12-06T00:00:00Z"):
        self.metrics = metrics
        self.findings = list(findings)
        self.finished_at = finished_at


def test_a_plain_rule_is_tagged_default():
    rows = rulehealth.summarise(Result({"LH-HDR-001": {"runs": 3, "requests": 3}}))
    assert rows[0].mode == "default"


def test_an_aggressive_rule_says_so():
    # LH-UPL-002 is the write probe: it can only hit under --aggressive
    rows = rulehealth.summarise(Result({"LH-UPL-002": {"runs": 3, "requests": 3}}))
    assert rows[0].mode == "aggressive"


def test_the_timing_rule_says_so():
    rows = rulehealth.summarise(Result({"LH-SQL-002": {"runs": 3, "requests": 3}}))
    assert rows[0].mode == "timing"


def test_the_mode_survives_folding_and_lands_in_json():
    report = rulehealth.fold([
        Result({"LH-UPL-002": {"runs": 1, "requests": 1}}),
        Result({"LH-HDR-001": {"runs": 1, "requests": 1}}),
    ])
    modes = {row.check_id: row.mode for row in report.rows}
    assert modes["LH-UPL-002"] == "aggressive"
    assert modes["LH-HDR-001"] == "default"
    payload = {row["check"]: row for row in (r.as_dict() for r in report.rows)}
    assert payload["LH-UPL-002"]["mode"] == "aggressive"
