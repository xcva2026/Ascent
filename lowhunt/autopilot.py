"""A bounded loop: run, look, decide what else is worth running.

Autopilot in most products means "let the model drive". Here it means something
narrower, and the narrowness is the feature:

* the loop may only choose from checks that already exist, and it runs them the
  normal way - same budgets, same rate limits, same evidence rules;
* it cannot write, cannot send a verb the check would not send, and cannot raise a
  severity;
* every round is capped (rounds, checks per round, requests), and every decision is
  written into a trace with the model name and the prompt digest, so the run can be
  replayed and argued with.

A run without a model is still a run: the loop stops after the first pass.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any, Callable

from lowhunt import perceive, plan, triage
from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.registry import select

__all__ = ["MAX_ROUNDS", "ask_next", "run"]

#: Rounds after the first pass. Two is enough to prove the loop works without
#: turning a scan into an unbounded agent.
MAX_ROUNDS = 2

#: Checks one round may add.
MAX_PER_ROUND = 3


def _summary(result: Any) -> dict[str, Any]:
    surface = getattr(result, "surface", {}) or {}
    return {
        "tech": list(getattr(result, "tech", ()) or ()),
        "pages": (getattr(result, "stats", None) and result.stats.pages) or 0,
        "forms": surface.get("forms") or 0,
        "params": list(surface.get("params") or ()),
        "endpoints": [row.get("path") for row in surface.get("endpoints") or ()
                      if isinstance(row, dict)],
        "authenticated": bool(result.auth.get("ok")) if getattr(result, "auth", None) else False,
    }


def ask_next(summary: dict[str, Any], findings: list[dict], candidates: list[str], *,
             model: str, base: str = triage.DEFAULT_BASE, timeout: float = 120.0,
             ask: Callable[[str], str] | None = None) -> tuple[list[str], str]:
    """Which of the candidates to run next, and the digest of the question asked."""
    already = sorted({str(item.get("check")) for item in findings})
    prompt = (
        "You are steering a security scan that already ran once. Below: the surface, "
        "the checks that already ran, and a list of checks that have NOT run. Name up "
        "to three of the unrun checks most likely to find something here.\n"
        'Answer with ONE JSON object: {"next": ["LH-XXXX-001"], "why": "one sentence"}\n'
        "Only ids from the unrun list. An empty list is valid.\n\n"
        "surface: " + json.dumps(summary, ensure_ascii=False) + "\n"
        "already ran: " + ", ".join(already[:80]) + "\n"
        "unrun: " + ", ".join(candidates[:80])
    )
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    try:
        if ask is not None:
            answer = ask(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            answer = str(payload.get("response") or "")
    except Exception:  # noqa: BLE001 - no model ends the loop, honestly
        return [], digest
    rows = plan.parse(answer, available=candidates, key="next")
    return rows[:MAX_PER_ROUND], digest


def run(url: str, *, rounds: int = MAX_ROUNDS, model: str = "qwen2.5:7b",
        base: str = triage.DEFAULT_BASE, profile: str = "standard",
        max_pages: int = 8, ask: Callable[[str], str] | None = None) -> dict[str, Any]:
    """Run, ask, run the answer. Returns the trace, findings included."""
    rounds = max(0, min(int(rounds), MAX_ROUNDS))
    cfg = ScanConfig(targets=[url], profile=profile, max_pages=max_pages, rate=0)
    chosen = select(cfg)
    first = asyncio.run(ScanEngine(cfg, checks=chosen).scan(url))
    trace: dict[str, Any] = {
        "url": url, "model": model, "rounds": [],
        "findings": [finding.as_dict() for finding in first.findings],
        "requests": first.stats.requests,
    }
    ran = {check.meta.id for check in chosen}
    findings = [finding.as_dict() for finding in first.findings]
    summary = _summary(first)
    for index in range(rounds):
        # Only hand-written checks are on the table: asking a model to pick from
        # eight thousand catalogue rows is the mistake the planner already made once.
        every = {check.meta.id for check in select(
            ScanConfig(targets=[url], profile="full", rate=0))
            if not check.meta.id.startswith("LH-NUC-")}
        unrun = sorted(every - ran)
        curated = perceive.for_surface(summary, unrun).ids()
        if not curated:
            # Nothing scored: the surface is thin, or everything relevant already ran.
            # Offer what is left rather than ending on a technicality.
            curated = unrun[:perceive.MAX_CANDIDATES]
        if not curated:
            trace["rounds"].append({"round": index + 1, "next": [], "why": "no candidates"})
            break
        nxt, digest = ask_next(summary, findings, curated, model=model, base=base, ask=ask)
        entry = {"round": index + 1, "candidates": len(curated), "next": nxt,
                 "prompt_sha": digest}
        if not nxt:
            trace["rounds"].append(dict(entry, why="model proposed nothing"))
            break
        more = select(ScanConfig(targets=[url], profile="full", rate=0, enable=nxt))
        result = asyncio.run(ScanEngine(
            ScanConfig(targets=[url], profile="full", max_pages=max_pages, rate=0,
                       enable=nxt), checks=more).scan(url))
        findings.extend(finding.as_dict() for finding in result.findings)
        trace["requests"] += result.stats.requests
        entry["found"] = len(result.findings)
        trace["rounds"].append(entry)
        ran |= set(nxt)
    trace["findings"] = findings
    return trace
