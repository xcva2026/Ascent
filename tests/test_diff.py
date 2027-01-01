"""Scan diffing: the reason fingerprints are structural rather than textual."""

from __future__ import annotations

import json

import pytest

from lowhunt.diff import diff_scans, load_scan
from lowhunt.models import Severity


def finding(fp: str, **kw) -> dict:
    base = {
        "id": fp,
        "check": "LH-HDR-003",
        "severity": "low",
        "url": "https://example.com/",
        "summary": "missing CSP",
    }
    base.update(kw)
    return base


def scan(*findings: dict, target: str = "https://example.com") -> dict:
    return {"tool": "lowhunt", "target": {"url": target}, "findings": list(findings)}


# --------------------------------------------------------------------------- #
# diffing
# --------------------------------------------------------------------------- #


def test_no_change_reports_empty_buckets():
    payload = scan(finding("a"), finding("b"))
    diff = diff_scans(payload, payload)
    assert diff.new == []
    assert diff.resolved == []
    assert len(diff.persisting) == 2
    assert diff.changed is False


def test_new_and_resolved_are_separated():
    before = scan(finding("a"), finding("b"))
    after = scan(finding("b"), finding("c"))
    diff = diff_scans(before, after)
    assert [f["id"] for f in diff.new] == ["c"]
    assert [f["id"] for f in diff.resolved] == ["a"]
    assert [f["id"] for f in diff.persisting] == ["b"]
    assert diff.changed is True


def test_severity_threshold_on_new_findings():
    before = scan()
    after = scan(finding("a", severity="low"), finding("b", severity="medium"))
    diff = diff_scans(before, after)
    assert diff.exceeds(Severity.INFO)
    assert diff.exceeds(Severity.MEDIUM)
    assert diff.exceeds(Severity.HIGH) is False
    assert diff.worst_new() == "medium"


def test_worst_new_is_none_when_clean():
    payload = scan(finding("a"))
    assert diff_scans(payload, payload).worst_new() == "none"


def test_targets_are_captured():
    before = scan(target="https://old.example.com")
    after = scan(target="https://new.example.com")
    diff = diff_scans(before, after, baseline_path="a.json", current_path="b.json")
    assert diff.baseline_target == "https://old.example.com"
    assert diff.current_target == "https://new.example.com"
    assert diff.as_dict()["baseline"]["path"] == "a.json"


def test_findings_without_fingerprint_are_ignored():
    before = {"target": {"url": "x"}, "findings": [{"severity": "low"}]}
    after = scan(finding("a"))
    diff = diff_scans(before, after)
    assert len(diff.new) == 1
    assert diff.resolved == []


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #


def test_console_rendering_mentions_both_buckets():
    diff = diff_scans(scan(finding("a")), scan(finding("b")))
    text = diff.render_console()
    assert "NEW" in text
    assert "RESOLVED" in text
    assert "lowhunt diff" in text


def test_console_rendering_handles_clean_scan():
    payload = scan(finding("a"))
    assert "no change" in diff_scans(payload, payload).render_console()


def test_markdown_rendering_has_tables():
    diff = diff_scans(scan(), scan(finding("a", severity="medium")))
    text = diff.render_markdown()
    assert "## New findings" in text
    assert "| Severity | Check | URL | Summary |" in text


def test_json_roundtrip():
    diff = diff_scans(scan(finding("a")), scan(finding("b")))
    payload = json.loads(diff.to_json())
    assert payload["counts"]["new"] == 1
    assert payload["counts"]["resolved"] == 1
    assert payload["tool"] == "lowhunt-diff"


def test_load_scan_rejects_non_report(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"hello": "world"}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_scan(str(path))


def test_load_scan_reads_report(tmp_path):
    path = tmp_path / "good.json"
    path.write_text(json.dumps(scan(finding("a"))), encoding="utf-8")
    loaded = load_scan(str(path))
    assert len(loaded["findings"]) == 1
