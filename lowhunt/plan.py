"""Scan planning: which checks to run first, given what the crawl already saw.

The engine runs target checks cheapest-first. That is a good default and a bad
plan: on a site with three parameters and a login form, the checks that could
actually fire are not the cheapest ones. This layer reads a summary of the surface
and asks a local model to order the existing checks - nothing more.

What it cannot do, by construction:

* it cannot invent a check: ids are filtered against the registry;
* it cannot skip one: the reorder is stable, every check stays in the list;
* it cannot change a check's behaviour, cost or budget.

The measurable claim is "the findings that matter arrive in fewer requests", and
the flag that enables it is off by default so the number can be measured instead
of assumed.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Callable, Iterable, Sequence

from lowhunt import triage

__all__ = ["ASK", "MAX_FIRST", "apply_order", "parse", "priorities", "prompt_for"]

#: How many checks the model may pull to the front. A plan that reorders everything
#: is not a plan, it is a shuffle.
MAX_FIRST = 6

#: Test seam: set to a callable to answer without a model, None uses Ollama.
ASK: Callable[[str], str] | None = None

PROMPT_HEAD = (
    "You are ordering security checks for one target. The crawl already happened; "
    "here is what the site exposes. Choose up to six check ids that are most likely "
    "to fire on THIS surface, most likely first.\n"
    "Answer with ONE JSON object:\n"
    '{"first": ["LH-XXXX-001"], "why": "one sentence"}\n'
    "Only ids from the provided list. An empty list is a valid answer.\n\n"
)


def prompt_for(summary: dict[str, Any], available: Sequence[str]) -> str:
    body = (
        "tech: " + ", ".join(sorted(summary.get("tech") or []) or ["unknown"]) + "\n"
        "pages: " + str(summary.get("pages") or 0) + "\n"
        "forms: " + str(summary.get("forms") or 0) + "\n"
        "params: " + ", ".join(sorted(summary.get("params") or [])[:40]) + "\n"
        "endpoints: " + ", ".join(sorted(summary.get("endpoints") or [])[:40]) + "\n"
        "checks: " + ", ".join(available[:400])
    )
    return PROMPT_HEAD + body


def parse(text: str, *, available: Iterable[str], key: str = "first") -> list[str]:
    """Ids the registry knows, in the model's order, capped."""
    known = {str(item) for item in available}
    body = (text or "").strip()
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(body[start:end + 1])
    except ValueError:
        return []
    rows = data.get(key) if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    out: list[str] = []
    for row in rows:
        value = str(row or "").strip()
        if value in known and value not in out:
            out.append(value)
        if len(out) >= MAX_FIRST:
            break
    return out


def apply_order(checks: Sequence[Any], first: Iterable[str]) -> list[Any]:
    """The same checks, with the named ones first; everything else keeps its order."""
    wanted = [str(item) for item in first]
    rank = {check_id: index for index, check_id in enumerate(wanted)}
    return sorted(checks, key=lambda check: rank.get(getattr(check.meta, "id", ""),
                                                     len(rank)))


def priorities(summary: dict[str, Any], available: Sequence[str], *, model: str,
               base: str = triage.DEFAULT_BASE, timeout: float = 120.0) -> tuple[list[str], str]:
    """(check ids to run first, prompt digest). Empty on any failure."""
    prompt = prompt_for(summary, available)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    try:
        if ASK is not None:
            answer = ASK(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            answer = str(payload.get("response") or "")
    except Exception:  # noqa: BLE001 - no model means keep the default order
        return [], digest
    return parse(answer, available=available), digest
