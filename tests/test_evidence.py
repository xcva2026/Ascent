"""Evidence has to survive someone else re-checking it."""

from __future__ import annotations

import json
import pathlib

from lowhunt import evidence


def _report(tmp_path: pathlib.Path, findings: int = 2) -> pathlib.Path:
    payload = {"target": {"url": "http://h", "host": "h"}, "counts": {"low": findings},
               "findings": [
                   {"check": "LH-HDR-003", "title": "Missing CSP", "severity": "low",
                    "confidence": "firm", "url": "http://h/%d" % index,
                    "summary": "no csp", "fingerprint": "fp%d" % index,
                    "evidence": {"response": "HTTP/1.1 200 OK"}}
                   for index in range(findings)]}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_a_package_verifies_right_after_it_is_written(tmp_path: pathlib.Path) -> None:
    pack = tmp_path / "pack"
    manifest = evidence.pack(_report(tmp_path), pack)
    assert manifest["findings"] == 2
    result = evidence.verify(pack)
    assert result["ok"] is True
    assert result["checked"] == 4          # two findings + timeline + readme


def test_every_finding_gets_its_own_file(tmp_path: pathlib.Path) -> None:
    pack = tmp_path / "pack"
    evidence.pack(_report(tmp_path, findings=3), pack)
    files = sorted((pack / "findings").glob("*.txt"))
    assert len(files) == 3


def test_the_evidence_is_verbatim(tmp_path: pathlib.Path) -> None:
    pack = tmp_path / "pack"
    evidence.pack(_report(tmp_path, findings=1), pack)
    text = next((pack / "findings").glob("*.txt")).read_text(encoding="utf-8")
    assert "HTTP/1.1 200 OK" in text
    assert "confidence firm" in text


def test_a_changed_file_is_reported(tmp_path: pathlib.Path) -> None:
    pack = tmp_path / "pack"
    evidence.pack(_report(tmp_path), pack)
    target = next((pack / "findings").glob("*.txt"))
    target.write_text("rewritten\n", encoding="utf-8")
    result = evidence.verify(pack)
    assert result["ok"] is False
    assert any("changed" in problem for problem in result["problems"])


def test_a_missing_file_is_reported(tmp_path: pathlib.Path) -> None:
    pack = tmp_path / "pack"
    evidence.pack(_report(tmp_path), pack)
    (pack / "timeline.txt").unlink()
    result = evidence.verify(pack)
    assert any("missing" in problem for problem in result["problems"])


def test_a_changed_source_report_is_reported(tmp_path: pathlib.Path) -> None:
    source = _report(tmp_path)
    pack = tmp_path / "pack"
    evidence.pack(source, pack)
    source.write_text('{"target": {}, "findings": []}', encoding="utf-8")
    result = evidence.verify(pack)
    assert any("source report changed" in problem for problem in result["problems"])


def test_a_directory_without_a_manifest_is_not_verifiable(tmp_path: pathlib.Path) -> None:
    result = evidence.verify(tmp_path)
    assert result["ok"] is False
    assert result["reason"] == "no manifest.json"
