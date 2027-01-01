"""Reports must survive the text a real scan produces.

Titles and evidence contain commas, quotes, pipes, angle brackets, newlines and
non-ASCII. Every format is consumed by something that parses it - Excel, an IDE,
a CI dashboard - so an unescaped character is a broken deliverable, not a
cosmetic issue.
"""

from __future__ import annotations

import csv
import json
import re
import xml.etree.ElementTree as ET

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, Severity, Target
from lowhunt.report import write_all

NASTY = 'comma, quote" pipe| amp& lt< gt> newline\n tab\t emoji\U0001F600 ' + 'x' * 120


def _result() -> ScanResult:
    target = Target.parse("http://127.0.0.1:9999")
    result = ScanResult(target=target, version="1.0.0b2")
    result.findings = [
        Finding(check_id="LH-TST-001", title=NASTY, severity=Severity.LOW,
                url='http://127.0.0.1:9999/a?x=1&y="2"|3', summary=NASTY,
                remediation=NASTY, detail=NASTY, confidence=Confidence.FIRM,
                cwe=("CWE-79",), owasp=("A03:2021",), tags=("test",),
                evidence=Evidence(request=NASTY, response=NASTY),
                meta={}),
    ]
    return result


def _write(tmp_path):
    written = write_all(_result(), ["json", "csv", "html", "markdown", "sarif",
                                    "junit", "vscode"], str(tmp_path), "hostile",
                        include_evidence=True)
    assert len(written) == 7
    return tmp_path


def test_json_round_trips(tmp_path):
    _write(tmp_path)
    data = json.loads((tmp_path / "hostile.json").read_text(encoding="utf-8"))
    payload = data[0] if isinstance(data, list) else data
    assert payload["findings"][0]["title"] == NASTY


def test_sarif_parses(tmp_path):
    _write(tmp_path)
    sarif = json.loads((tmp_path / "hostile.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"][0]["message"]["text"]


def test_junit_is_valid_xml(tmp_path):
    _write(tmp_path)
    root = ET.parse(tmp_path / "hostile.xml").getroot()
    assert root.findall(".//testcase")


def test_csv_preserves_the_field_exactly(tmp_path):
    _write(tmp_path)
    with (tmp_path / "hostile.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.reader(fh))
    assert any(NASTY in row for row in rows[1:])


def test_markdown_table_cell_is_escaped(tmp_path):
    _write(tmp_path)
    text = (tmp_path / "hostile.md").read_text(encoding="utf-8")
    row = next(line for line in text.splitlines() if line.startswith("| `LH-TST-001`"))
    # split on unescaped pipes only: an escaped \| must not create a new column
    cells = re.split(r"(?<!\\)\|", row)[1:-1]
    assert len(cells) == 4
    assert "\\|" in row


def test_html_escapes_markup(tmp_path):
    _write(tmp_path)
    text = (tmp_path / "hostile.html").read_text(encoding="utf-8")
    assert "&lt;" in text
    assert "<gt>" not in text
