"""Ninth report format: the payload exchange beside its baseline statement.

Every other format prints the matched bytes. None of them show what the response
looked like without the payload, which is the comparison a reviewer actually makes
when deciding whether a finding is real:

    baseline ................ PAYLOAD ................
    the same request, no attack   the same request, with it
    - identical                    + the line that differs, marked

The data already exists: the injection checks record the exploited request, the
response, and a note stating what the baseline did or did not contain. This module
lays those three out so the comparison takes one glance instead of three lookups.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.report.base import Reporter

#: how much of each response is shown, and how wide a line may be
MAX_LINES = 12
MAX_WIDTH = 160


def _first_line(text: str) -> str:
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()[:MAX_WIDTH]
    return ""


def _marker_lines(response: str, matched: Iterable[str]) -> list[str]:
    """Response lines with the matched markers marked, capped at MAX_LINES."""
    markers = [item for item in matched if item and len(item) >= 4]
    out: list[str] = []
    for line in (response or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        hit = any(marker in stripped for marker in markers)
        out.append(("    + " if hit else "      ") + stripped[:MAX_WIDTH])
        if len(out) >= MAX_LINES:
            break
    return out


class EvidenceDiffReporter(Reporter):
    """Render findings with their baseline beside the exploited response."""

    key = "evidence-diff"
    #: its own suffix: junit already claims .txt, and two formats writing the same
    #: file name means one of them silently overwrites the other
    extension = "evidence.md"

    def render(self, result: object) -> str:
        findings = getattr(result, "findings", None) or []
        header = "evidence diff - %d finding(s)" % len(findings)
        if not findings:
            return header + "\n\nnothing to compare"

        blocks: list[str] = [header]
        for finding in findings:
            evidence = getattr(finding, "evidence", None)
            request = _first_line(getattr(evidence, "request", ""))
            response = str(getattr(evidence, "response", "") or "")
            note = str(getattr(evidence, "note", "") or "").strip()
            matched = tuple(getattr(evidence, "matched", ()) or ())

            blocks.append("")
            blocks.append("== %s | %s | %s" % (
                getattr(finding, "check_id", "?"),
                getattr(getattr(finding, "severity", ""), "name",
                        str(getattr(finding, "severity", ""))),
                str(getattr(finding, "url", ""))[:MAX_WIDTH],
            ))
            blocks.append("   payload   " + (request or "(request not recorded)"))
            blocks.append("   baseline  " + (note or "(no baseline recorded - compare by hand)"))
            blocks.extend(_marker_lines(response, matched) or ["      (response not recorded)"])
        return "\n".join(blocks)


__all__ = ["EvidenceDiffReporter"]
