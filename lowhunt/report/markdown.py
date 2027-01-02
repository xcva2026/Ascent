"""Markdown: PR comments, ticket bodies, review threads.

Evidence is folded into ``<details>`` so a 40-finding report stays scannable in
a GitHub comment, where only the first screen is read anyway.
"""

from __future__ import annotations

from lowhunt import i18n, notes, repro
from lowhunt.models import Finding, ScanResult, Severity
from lowhunt.report.base import Reporter

_SEVERITY_ORDER = (
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
)


class MarkdownReporter(Reporter):
    name = "markdown"
    extension = "md"

    def render(self, result: ScanResult) -> str:
        out: list[str] = []
        out.extend(self._header(result))
        out.extend(self._severity_table(result))

        if not result.findings:
            return "\n".join(out + self._empty(result))

        grouped = _group(result.sorted_findings())
        out.extend(self._fix_first(result))
        out.extend(self._summary_table(grouped))
        out.extend(self._details(grouped))
        out.extend(_errors(result))
        return "\n".join(out)

    @staticmethod
    def _fix_first(result: ScanResult) -> list[str]:
        """The ranked queue head, so the reader starts with an answer, not a table."""
        ranked = result.fix_first(limit=5)
        if not ranked:
            return []
        lines = ["## Fix first", "", "| Priority | ID | Title | Why |", "|---|---|---|---|"]
        for item in ranked:
            title = _md(i18n.check_title(str(item["check"]), str(item["title"])))
            lines.append(
                f"| {item['priority']} | `{item['check']}` | {title} | {item['why']} |"
            )
        lines.append("")
        return lines

    # -- sections ---------------------------------------------------------- #

    @staticmethod
    def _header(result: ScanResult) -> list[str]:
        stats = result.stats
        effort = (
            f"{stats.requests} request(s), {stats.pages} page(s), "
            f"{stats.cached} cache hit(s), {stats.coalesced} coalesced, "
            f"{stats.elapsed_s}s"
        )
        if stats.backpressure:
            effort += f", throttled {stats.backpressure}x"
        extra: list[str] = []
        if result.tech:
            extra.append("- **Stack**: " + ", ".join(result.tech[:10]))
        if result.grade:
            extra.append(
                f"- **Posture**: {result.grade} ({result.score}/100) · "
                f"{result.surface.get('endpoint_count', 0)} endpoint(s) inventoried"
            )
        return [
            f"# lowhunt report — {result.target.url}",
            "",
            f"- **Target**: `{result.target.url}`",
            f"- **Host**: `{result.target.host}`",
            f"- **Started**: {result.started_at}",
            f"- **Finished**: {result.finished_at}",
            f"- **Tool**: lowhunt {result.version}",
            f"- **Effort**: {effort}",
            f"- **Risk score**: {result.risk_score}/100",
            *extra,
            "",
        ]

    @staticmethod
    def _severity_table(result: ScanResult) -> list[str]:
        counts = result.counts()
        lines = ["## Findings by severity", "", "| Severity | Count |", "|---|---|"]
        for level in _SEVERITY_ORDER:
            count = counts.get(level.name.lower(), 0)
            if count:
                lines.append(f"| {level.label} | {count} |")
        if not result.findings:
            lines.append("| — | 0 |")
        lines.append("")
        return lines

    @staticmethod
    def _empty(result: ScanResult) -> list[str]:
        lines = [
            "**No findings at or above the configured threshold.** The target "
            "answered every probe without producing a reportable signal - which is "
            "a result, not a failure, but it is not a clean bill of health either: "
            "this tool covers a specific band of low/medium issues and says nothing "
            "about application logic, authentication, or business rules.",
            "",
        ]
        lines.extend(_errors(result))
        return lines

    @staticmethod
    def _summary_table(grouped: dict[str, list[Finding]]) -> list[str]:
        lines = ["## Summary", "", "| ID | Severity | Title | Hits |", "|---|---|---|---|"]
        for check_id, items in grouped.items():
            top = items[0]
            title = _md(i18n.check_title(str(check_id), str(top.title)))
            lines.append(
                f"| `{check_id}` | {top.severity.label} | {title} | {len(items)} |"
            )
        lines.append("")
        return lines

    def _details(self, grouped: dict[str, list[Finding]]) -> list[str]:
        lines = ["## Details", ""]
        for check_id, items in grouped.items():
            top = items[0]
            title = _md(i18n.check_title(str(check_id), str(top.title)))
            lines.append(f"### {top.severity.label} — {title} (`{check_id}`)")
            lines.append("")
            lines.append(top.summary)
            lines.append("")
            refs = self._refs(top)
            if refs:
                lines.extend([refs, ""])
            if top.remediation:
                lines.extend(["**Remediation**", "", top.remediation, ""])
            command, note = repro.for_finding(top)
            if command:
                lines.extend(["**Reproduce**", "", "```bash", command, "```"])
                if note:
                    lines.extend(["", "_" + note + "_"])
                lines.extend(["", "After fixing, re-run just this check:", "", "```bash",
                              notes.hint_for(top), "```", ""])
            lines.append(f"**Affected ({len(items)})**")
            lines.append("")
            for item in items[:40]:
                lines.append(
                    f"- `{item.url}` — {_md(item.summary)} "
                    f"_({item.confidence.label})_"
                )
            if len(items) > 40:
                lines.append(f"- … and {len(items) - 40} more")
            lines.append("")
            if self.include_evidence:
                lines.extend(_evidence_block(items[0]))
        return lines

    @staticmethod
    def _refs(finding: Finding) -> str:
        refs: list[str] = []
        if finding.cwe:
            refs.append("CWE: " + ", ".join(
                f"[{c}](https://cwe.mitre.org/data/definitions/{c.split('-')[-1]}.html)"
                for c in finding.cwe
            ))
        if finding.owasp:
            refs.append("OWASP: " + ", ".join(finding.owasp))
        return " · ".join(refs)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def _group(findings: list[Finding]) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.check_id, []).append(finding)
    return grouped


def _md(text: str) -> str:
    return (text or "").replace("|", "\\|").replace("\n", " ")


def _evidence_block(finding: Finding) -> list[str]:
    evidence = finding.evidence
    if not evidence or not (evidence.request or evidence.response):
        return []
    lines = ["<details><summary>Evidence</summary>", ""]
    if evidence.request:
        lines.extend(["```http", evidence.request, "```"])
    if evidence.response:
        lines.extend(["```http", evidence.response, "```"])
    if evidence.note:
        lines.append(evidence.note)
    lines.extend(["", "</details>", ""])
    return lines


def _errors(result: ScanResult) -> list[str]:
    if not result.errors:
        return []
    lines = ["## Check errors", ""]
    for err in result.errors[:50]:
        lines.append(f"- `{_md(err)}`")
    lines.append("")
    return lines


__all__ = ["MarkdownReporter"]
