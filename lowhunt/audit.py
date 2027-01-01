"""Auditing a check against its own words.

Every rule here carries a docstring that states what it does, what it refuses to do,
and why. Those sentences are the contract a reviewer trusts. When the code drifts,
the sentence keeps promising something the code stopped doing - and nothing fails,
because a docstring is not executable.

This layer asks a local model to read one file and list the places where the words
and the code disagree. It is deliberately narrow:

* it produces claims, never edits; a claim is a question for a human;
* every claim must quote a line number and a one-sentence disagreement;
* an answer that does not fit that shape is dropped, not interpreted.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable

from lowhunt import triage

__all__ = ["Claim", "MAX_CLAIMS", "audit", "parse", "prompt_for"]

#: How many claims one file may produce. A model asked for "all problems" will list
#: twenty style opinions; five is enough to read.
MAX_CLAIMS = 5

_PLACEHOLDER = re.compile(r"\b[XY]\b")

PROMPT_HEAD = (
    "Read the Python file below. It is one rule of a security scanner: a docstring "
    "that states what the rule proves, and code that does it.\n"
    "List ONLY concrete disagreements between the words and the code: the docstring "
    "promises something the code does not do, a comment describes a different check, "
    "a guarantee is missing. No style opinions, no praise.\n"
    "Answer with ONE JSON object:\n"
    '{"claims": [{"line": 42, "claim": "the docstring promises a timing check",'
    ' "why": "the code only compares status codes"}]}\n'
    "An empty list is a valid and common answer.\n\n"
)


@dataclass(frozen=True, slots=True)
class Claim:
    line: int
    claim: str
    why: str


def prompt_for(source: str, *, path: str = "", limit: int = 14_000) -> str:
    return PROMPT_HEAD + "file: " + str(path) + "\n" + source[:limit]


def parse(text: str, *, line_count: int = 10_000) -> list[Claim]:
    """Validated claims; anything that does not fit the shape is dropped."""
    body = (text or "").strip()
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(body[start:end + 1])
    except ValueError:
        return []
    rows = data.get("claims") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    out: list[Claim] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            line = int(row.get("line") or 0)
        except (TypeError, ValueError):
            continue
        claim = str(row.get("claim") or "").strip()
        why = str(row.get("why") or "").strip()
        if not claim or not why:
            continue
        if len(claim) > 300 or len(why) > 300:
            continue
        if line < 0 or line > line_count + 1:
            continue
        if _PLACEHOLDER.search(claim) or _PLACEHOLDER.search(why):
            continue    # the schema template leaked into the answer
        out.append(Claim(line=line, claim=claim, why=why))
        if len(out) >= MAX_CLAIMS:
            break
    return out


def audit(source: str, *, model: str, path: str = "",
          base: str = triage.DEFAULT_BASE, timeout: float = 180.0,
          ask: Callable[[str], str] | None = None) -> tuple[list[Claim], str]:
    """(claims, prompt digest). No claims is a normal outcome, not a failure."""
    prompt = prompt_for(source, path=path)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    try:
        if ask is not None:
            answer = ask(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            answer = str(payload.get("response") or "")
    except triage.TriageUnavailable:
        raise
    except Exception as exc:  # noqa: BLE001 - injected ask helpers may raise anything
        raise triage.TriageUnavailable(f"model call failed: {exc}") from exc
    # An empty or unparseable answer is a normal outcome, not a failure; a call
    # that never happened is not, and must not print as "no disagreement found".
    return parse(answer, line_count=source.count("\n") + 1), digest
