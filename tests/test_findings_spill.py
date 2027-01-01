"""--findings-jsonl mirrors findings as they arrive (B7 wiring)."""

from __future__ import annotations

import json

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.models import Confidence, Finding, Severity


def finding(marker: str) -> Finding:
    return Finding(check_id="LH-TEST-001", title="t", severity=Severity.LOW,
                   url="http://example.com/" + marker, summary=marker,
                   confidence=Confidence.FIRM)


def test_without_the_flag_nothing_is_written(tmp_path):
    config = ScanConfig(targets=["http://example.com"])
    engine = ScanEngine(config, checks=[])
    engine._spill(finding("a"))
    assert list(tmp_path.iterdir()) == []
    assert getattr(engine, "_store", None) is None


def test_each_finding_is_flushed_before_the_scan_ends(tmp_path):
    path = tmp_path / "findings.jsonl"
    config = ScanConfig(targets=["http://example.com"], findings_path=str(path))
    engine = ScanEngine(config, checks=[])
    engine._spill(finding("a"))
    on_disk = path.read_text(encoding="utf-8")
    engine._spill(finding("b"))
    engine._store.close()
    lines = [json.loads(line) for line in on_disk.strip().splitlines()]
    assert [row["summary"] for row in lines] == ["a"]
    all_rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [row["summary"] for row in all_rows] == ["a", "b"]
