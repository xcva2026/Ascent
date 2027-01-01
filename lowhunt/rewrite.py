"""Rewriting a finding's wording, with the claims held fixed.

A report is read by a human, and the sentence a rule emits is written for a
reviewer who already knows the rule. A model can say the same thing in plainer
words. That is the whole job - and the reason this module is allowed near a report
at all is that it cannot change what the report claims:

* the new sentence goes into summary_ai; the original summary is never touched;
* a rewrite that introduces a number, a URL or a host that was not in the original
  is discarded, because that is the model adding a fact;
* nothing here can touch severity, evidence or the check id.

Anything that fails a guard is dropped silently: the original wording is already
correct, it is merely less readable.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable

from lowhunt import triage

__all__ = ["apply", "prompt_for", "rewrite", "verdict"]

#: A rewrite shorter than this is not an explanation; longer is not a sentence.
MIN_CHARS = 20
MAX_CHARS = 400

_DIGITS = re.compile(r"\d+")
_URL = re.compile(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_META = re.compile(r"^\s*(?:the summary|this finding|the check|the report)\b", re.I)

PROMPT_HEAD = (
    "Rewrite the summary below in one plain sentence for an engineer who does not "
    "know this scanner. Write about the site, not about the report: never start with "
    "the summary, this finding or the check. Do not add facts: no new numbers, no "
    "new hosts, no new URLs, no severity words. Keep every claim the original "
    "makes. Answer with the sentence only."
)

def prompt_for(finding: dict[str, Any]) -> str:
    return (PROMPT_HEAD
            + "check: " + str(finding.get("check")) + "\n"
            + "title: " + str(finding.get("title")) + "\n"
            + "summary: " + str(finding.get("summary")) + "\n")


def _numbers(text: str) -> set[str]:
    return set(_DIGITS.findall(text or ""))


def _hosts(text: str) -> set[str]:
    return {match.group(0).lower() for match in _URL.finditer(text or "")}


def verdict(original: str, candidate: str) -> str:
    """Why the candidate is unacceptable, or "" when it passes every guard."""
    text = " ".join((candidate or "").split())
    if not text:
        return "empty"
    if len(text) < MIN_CHARS:
        return "too short"
    if len(text) > MAX_CHARS:
        return "too long"
    if not _numbers(text) <= _numbers(original):
        return "invented a number"
    if not _hosts(text) <= _hosts(original):
        return "invented a host"

    if _META.match(text):
        return "talks about the report, not the site"
    return ""


def rewrite(finding: dict[str, Any], *, model: str, base: str = triage.DEFAULT_BASE,
            timeout: float = 120.0, ask: Callable[[str], str] | None = None) -> tuple[str, str]:
    """(rewritten summary or "", prompt digest). Empty means "keep the original"."""
    prompt = prompt_for(finding)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    original = str(finding.get("summary") or "")
    try:
        if ask is not None:
            answer = ask(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            answer = str(payload.get("response") or "")
    except Exception:  # noqa: BLE001 - a missing model leaves the report as it was
        return "", digest
    text = " ".join((answer or "").split())
    if verdict(original, text):
        return "", digest
    return text, digest


def apply(report: dict[str, Any], rewrites: dict[str, tuple[str, str]]) -> dict[str, Any]:
    """A copy of the report with summary_ai added where a rewrite survived."""
    out = json.loads(json.dumps(report))
    changed = 0
    for finding in out.get("findings") or []:
        key = str(finding.get("id") or "")
        text, digest = rewrites.get(key, ("", ""))
        if not text:
            continue
        finding["summary_ai"] = text
        finding["ai_rewrite"] = {"model": "", "prompt_sha": digest}
        changed += 1
    if changed:
        out["ai_rewritten"] = changed
    return out
