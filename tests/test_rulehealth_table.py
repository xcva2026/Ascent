"""The human table must show the mode, not just the JSON (HANDOVER P2)."""

from __future__ import annotations

from lowhunt import rulehealth


class Result:
    def __init__(self, metrics):
        self.metrics = metrics
        self.findings = []
        self.finished_at = "2026-01-01T00:00:00Z"


def test_the_table_says_which_mode_a_silent_rule_needs():
    report = rulehealth.fold([Result({
        "LH-UPL-002": {"runs": 5, "requests": 30, "seconds": 1.5},
        "LH-HDR-001": {"runs": 5, "requests": 5, "seconds": 0.1},
    })])
    table = rulehealth.render(report, days=30, limit=10)
    assert "mode" in table
    assert "aggressive" in table
    assert "default" in table
