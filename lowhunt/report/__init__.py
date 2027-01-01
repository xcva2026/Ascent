"""Report packages: one renderer per module, one factory here.

Adding a format means adding a module and one line to ``_REGISTRY``. Nothing
else in the codebase imports the concrete classes - callers use ``get(name)``.
"""

from __future__ import annotations

from typing import Sequence, Type

from lowhunt.models import ScanResult
from lowhunt.report.base import Reporter
from lowhunt.report.console import ConsoleReporter
from lowhunt.report.evidence_diff import EvidenceDiffReporter
from lowhunt.report.html import HtmlReporter
from lowhunt.report.json_report import JsonReporter
from lowhunt.report.markdown import MarkdownReporter
from lowhunt.report.misc import CsvReporter, JunitReporter
from lowhunt.report.sarif import SarifReporter
from lowhunt.report.vscode import VscodeReporter

_REGISTRY: dict[str, Type[Reporter]] = {
    "json": JsonReporter,
    "sarif": SarifReporter,
    "markdown": MarkdownReporter,
    "md": MarkdownReporter,
    "html": HtmlReporter,
    "csv": CsvReporter,
    "junit": JunitReporter,
    "xml": JunitReporter,
    "vscode": VscodeReporter,
    "evidence-diff": EvidenceDiffReporter,
    "evidence": EvidenceDiffReporter,
}

#: names accepted by ``--format``; aliases are intentionally not listed
_CANONICAL = ("console", "csv", "evidence-diff", "html", "json", "junit",
              "markdown", "sarif", "vscode")


def get(name: str) -> type[Reporter]:
    key = name.strip().lower()
    if key not in _REGISTRY:
        raise KeyError(
            f"unknown report format {name!r}; choose from {', '.join(available())}"
        )
    return _REGISTRY[key]


def available() -> list[str]:
    return sorted(_CANONICAL)


def write_all(
    result: ScanResult,
    formats: Sequence[str],
    directory: str,
    stem: str,
    *,
    include_evidence: bool = True,
) -> list[str]:
    written: list[str] = []
    for fmt in formats:
        if fmt.strip().lower() == "console":
            continue          # stdout, not a document
        reporter = get(fmt)(include_evidence=include_evidence)
        if not reporter.produces_file:
            continue
        written.append(reporter.write(result, directory, stem))
    return written


__all__ = [
    "ConsoleReporter",
    "CsvReporter",
    "HtmlReporter",
    "JsonReporter",
    "JunitReporter",
    "MarkdownReporter",
    "Reporter",
    "SarifReporter",
    "available",
    "get",
    "write_all",
]
