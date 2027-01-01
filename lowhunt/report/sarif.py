"""SARIF 2.1.0 - consumable by GitHub code scanning, Azure DevOps, DefectDojo.

Two details do the heavy lifting here:

* ``partialFingerprints`` carries our structural hash, so GitHub deduplicates
  the same finding across pushes instead of reopening it every run;
* ``security-severity`` maps severity onto GitHub's 0-10 CVSS-ish scale, which
  is what drives the security tab's prioritisation.
"""

from __future__ import annotations

import json
from typing import Any

from lowhunt.models import Finding, ScanResult, Severity
from lowhunt.report.base import Reporter

_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

_SECURITY_SEVERITY = {
    Severity.INFO: "0.0",
    Severity.LOW: "3.1",
    Severity.MEDIUM: "5.3",
    Severity.HIGH: "7.5",
    Severity.CRITICAL: "9.1",
}


class SarifReporter(Reporter):
    name = "sarif"
    extension = "sarif"

    def render(self, result: ScanResult) -> str:
        rules: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in result.sorted_findings():
            if finding.check_id not in rules:
                rules[finding.check_id] = self._rule(finding)
            results.append(
                self._result(finding, index=list(rules).index(finding.check_id))
            )

        payload = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "lowhunt",
                        "informationUri": "https://github.com/xcva2026/Ascent",
                        "version": result.version,
                        "rules": list(rules.values()),
                    },
                },
                "invocations": [{
                    "executionSuccessful": not result.errors,
                    "startTimeUtc": result.started_at,
                    "endTimeUtc": result.finished_at,
                    "toolExecutionNotifications": [
                        {"level": "note", "message": {"text": err}}
                        for err in result.errors[:50]
                    ],
                }],
                "originalUriBaseIds": {"target": {"uri": result.target.root}},
                "properties": {
                    "stats": result.stats.as_dict(),
                    "counts": result.counts(),
                    "risk_score": result.risk_score,
                },
                "results": results,
            }],
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)

    # -- builders ---------------------------------------------------------- #

    @staticmethod
    def _rule(finding: Finding) -> dict[str, Any]:
        text = finding.remediation or finding.summary
        return {
            "id": finding.check_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.summary},
            "help": {"text": text, "markdown": text},
            "defaultConfiguration": {"level": _LEVEL[finding.severity]},
            "properties": {
                "tags": list(finding.tags),
                "security-severity": _SECURITY_SEVERITY[finding.severity],
                "cwe": list(finding.cwe),
                "owasp": list(finding.owasp),
            },
        }

    @staticmethod
    def _result(finding: Finding, *, index: int) -> dict[str, Any]:
        return {
            "ruleId": finding.check_id,
            "ruleIndex": index,
            "level": _LEVEL[finding.severity],
            "message": {"text": finding.summary},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.url},
                },
            }],
            "partialFingerprints": {"lowhuntFingerprint/v1": finding.fingerprint},
            "properties": {
                "confidence": finding.confidence.name.lower(),
                "severity": finding.severity.name.lower(),
            },
        }


__all__ = ["SarifReporter"]
