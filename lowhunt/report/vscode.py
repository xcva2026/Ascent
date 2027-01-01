"""Editor problem-matcher output (C4).

VS Code, Emacs compilation-mode and most CI log parsers accept the same shape:

    <file>:<line>:<column>: <severity>: <message>

A web finding has no file, so the URL takes that slot and line/column are always
1. It is a compromise, and a useful one: the editor turns a scan into a list you
can jump through, and the message stays greppable.

Severity words are the ones those parsers colour: error, warning, info.
"""

from __future__ import annotations

from lowhunt.models import ScanResult, Severity
from lowhunt.report.base import Reporter

_WORD = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "info",
    Severity.INFO: "info",
}


class VscodeReporter(Reporter):
    name = "vscode"
    extension = "txt"

    def render(self, result: ScanResult) -> str:
        lines: list[str] = []
        for finding in result.sorted_findings():
            message = f"{finding.check_id} {finding.title}".replace("\n", " ").strip()
            lines.append(
                f"{finding.url}:1:1: {_WORD[finding.severity]}: {message}"
            )
        return "\n".join(lines) + ("\n" if lines else "")


__all__ = ["VscodeReporter"]
