"""Asking questions about a finished report, with the report as the only source.

The value of a chat layer over a report is not that it knows more - it is that it
finds what is already there faster. That only holds if it cannot import outside
knowledge, so the contract is:

* the prompt carries the report and nothing else;
* an answer that names a check id or a URL the report does not contain is marked
  ungrounded, and the caller is told rather than shown a confident invention;
* "not in the report" is a valid, expected answer.

Every answer returns the digest of the context it was built from, so the exchange
can be replayed against the same bytes.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable

from lowhunt import triage

__all__ = ["answer", "context_for", "grounded"]

#: Findings whose evidence is small enough to include. A report with 300 findings
#: cannot be pasted into a prompt; the summary table covers the rest.
MAX_DETAIL = 12

PROMPT_HEAD = (
    "Answer the question using ONLY the report below. If the report does not contain "
    "the answer, reply exactly: not in the report. Cite finding ids like #12. Do not "
    "use outside knowledge, and do not guess.\n\n"
)


def context_for(report: dict[str, Any], *, limit: int = MAX_DETAIL) -> str:
    """A compact, deterministic view of the report: counts, table, some evidence."""
    counts = report.get("counts") or {}
    target = (report.get("target") or {}).get("url") or ""
    lines = [
        "target: " + str(target),
        "counts: " + json.dumps(counts, sort_keys=True),
        "findings:",
    ]
    findings = report.get("findings") or []
    for index, finding in enumerate(findings[:limit], start=1):
        lines.append("#%d %s [%s] %s - %s" % (
            index,
            finding.get("check"),
            finding.get("severity"),
            finding.get("url"),
            finding.get("title"),
        ))
        # A question about the evidence needs the evidence. Bounded hard: a report
        # with long proof blobs would otherwise fill the whole prompt.
        evidence = finding.get("evidence") or {}
        bits = []
        if evidence.get("matched"):
            bits.append("matched=" + json.dumps(evidence.get("matched"), ensure_ascii=False)[:120])
        if evidence.get("response"):
            bits.append("response=" + str(evidence.get("response"))[:160])
        if evidence.get("note"):
            bits.append("note=" + str(evidence.get("note"))[:120])
        if bits:
            lines.append("   " + " | ".join(bits))
    if len(findings) > limit:
        lines.append("... %d more finding(s) not shown" % (len(findings) - limit))
    return "\n".join(lines)


def prompt_for(report: dict[str, Any], question: str) -> str:
    return (PROMPT_HEAD
            + "question: " + str(question).strip() + "\n\n"
            + "report:\n" + context_for(report))


def grounded(answer_text: str, report: dict[str, Any]) -> bool:
    """False when the answer names a check id or URL the report never mentioned."""
    text = answer_text or ""
    known_checks = {str(f.get("check")) for f in report.get("findings") or []}
    for token in re.findall(r"LH-[A-Z]+-\d{3}", text):
        if token not in known_checks:
            return False
    known_urls = {str(f.get("url")) for f in report.get("findings") or []}
    for token in re.findall(r"https?://[^\s)\]\"']+", text):
        if not any(token.rstrip(".,;") in url for url in known_urls):
            return False
    return True


def answer(report: dict[str, Any], question: str, *, model: str,
           base: str = triage.DEFAULT_BASE, timeout: float = 120.0,
           ask: Callable[[str], str] | None = None) -> dict[str, Any]:
    """{answer, grounded, digest, degraded}. A failed call answers honestly."""
    prompt = prompt_for(report, question)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    try:
        if ask is not None:
            text = ask(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            text = str(payload.get("response") or "")
    except Exception as exc:  # noqa: BLE001 - a missing model is not an answer
        return {"answer": "", "grounded": False, "digest": digest, "degraded": True,
                "detail": type(exc).__name__ + ": " + str(exc)[:160]}
    cleaned = " ".join((text or "").split())
    if not cleaned:
        return {"answer": "", "grounded": False, "digest": digest, "degraded": True,
                "detail": "empty answer"}
    return {"answer": cleaned, "grounded": grounded(cleaned, report),
            "digest": digest, "degraded": False, "detail": ""}
