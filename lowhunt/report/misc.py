"""CSV and JUnit - the two formats legacy CI actually consumes.

Kept together because they share a trait the other renderers lack: they are
lossy. Both flatten a finding to one row / one testcase, which is exactly what
a pipeline wants and exactly what a human triaging a report does not.
"""

from __future__ import annotations

import csv
import io
import xml.etree.ElementTree as ET

from lowhunt.models import ScanResult
from lowhunt.report.base import Reporter


class CsvReporter(Reporter):
    name = "csv"
    extension = "csv"

    def render(self, result: ScanResult) -> str:
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow([
            "id", "check", "severity", "confidence", "title", "url", "cwe", "summary",
        ])
        for finding in result.sorted_findings():
            writer.writerow([
                finding.fingerprint,
                finding.check_id,
                finding.severity.name.lower(),
                finding.confidence.name.lower(),
                finding.title,
                finding.url,
                " ".join(finding.cwe),
                finding.summary,
            ])
        return buf.getvalue()


class JunitReporter(Reporter):
    name = "junit"
    extension = "xml"

    def render(self, result: ScanResult) -> str:
        grouped: dict[str, list[Finding]] = {}
        for finding in result.sorted_findings():
            grouped.setdefault(finding.check_id, []).append(finding)

        suite = ET.Element("testsuite", {
            "name": f"lowhunt:{result.target.host}",
            "tests": str(max(1, len(grouped))),
            "failures": str(len(grouped)),
            "errors": str(len(result.errors)),
            "time": f"{result.stats.elapsed_s}",
        })

        if not grouped:
            ET.SubElement(suite, "testcase", {
                "name": "no-findings", "classname": "lowhunt", "time": "0",
            })
        else:
            for check_id, items in grouped.items():
                top = items[0]
                case = ET.SubElement(suite, "testcase", {
                    "name": check_id,
                    "classname": f"lowhunt.{top.severity.name.lower()}",
                    "time": "0",
                })
                body = f"{top.title}: {top.summary}\n" + "\n".join(
                    f"- {item.url}: {item.summary}" for item in items[:30]
                )
                failure = ET.SubElement(case, "failure", {
                    "type": check_id,
                    "message": top.summary[:300],
                })
                failure.text = body

        return _pretty(suite)


def _pretty(root: ET.Element) -> str:
    """ElementTree in 3.10 has no indent argument, so do it by hand."""
    try:
        ET.indent(root, space="  ")
    except AttributeError:  # pragma: no cover - 3.9 fallback
        pass
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(
        root, encoding="unicode"
    )


__all__ = ["CsvReporter", "JunitReporter"]
