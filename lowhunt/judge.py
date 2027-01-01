"""Structured adjudication: ask the local model a yes/no question, keep it on a leash.

Nine layers of model assistance were planned. This is the one that pays for itself
first: a reviewer asks "is this finding real", and a wrong answer must never make a
report look worse. So the contract is narrow on purpose:

* the model gets one finding and must answer with one JSON object;
* anything else - prose, a missing key, a timeout, no model installed - is reported
  as degraded, and a degraded verdict changes nothing;
* the verdict can annotate and (opt-in) demote, never promote. A model that could
  raise a severity would be a model that invents findings.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable

from lowhunt import triage

__all__ = ["Verdict", "annotate", "judge", "parse", "prompt_for"]

#: The only answer shape accepted. Everything else is degraded.
KEYS = ("is_real", "why", "confidence")
CONFIDENCES = ("high", "medium", "low")

PROMPT_HEAD = (
    "You are reviewing one web security finding. Decide whether the evidence "
    "supports it as a real issue on this target.\n"
    "Answer with ONE JSON object and nothing else:\n"
    '{"is_real": true, "why": "one sentence", "confidence": "high"}\n\n'
)


@dataclass(slots=True)
class Verdict:
    """What the model said, and whether it is allowed to say it."""

    is_real: bool | None = None
    why: str = ""
    confidence: str = ""
    model: str = ""
    prompt_sha: str = ""
    degraded: bool = True
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "is_real": self.is_real,
            "why": self.why,
            "confidence": self.confidence,
            "model": self.model,
            "prompt_sha": self.prompt_sha,
            "degraded": self.degraded,
            "detail": self.detail,
        }


def prompt_for(finding: dict[str, Any]) -> str:
    """One finding, one question, one answer shape."""
    evidence = json.dumps(finding.get("evidence") or {}, ensure_ascii=False)[:1500]
    body = (
        "check: " + str(finding.get("check")) + "\n"
        "severity: " + str(finding.get("severity")) + "\n"
        "url: " + str(finding.get("url")) + "\n"
        "title: " + str(finding.get("title")) + "\n"
        "summary: " + str(finding.get("summary")) + "\n"
        "evidence: " + evidence
    )
    return PROMPT_HEAD + body


def parse(text: str) -> dict[str, Any] | None:
    """The JSON object inside the answer, or None when it is not that shape."""
    body = (text or "").strip()
    start = body.find("{")
    end = body.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        data = json.loads(body[start:end + 1])
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if any(key not in data for key in KEYS):
        return None
    if not isinstance(data.get("is_real"), bool):
        return None
    if not isinstance(data.get("why"), str) or not data["why"].strip():
        return None
    if str(data.get("confidence")).lower() not in CONFIDENCES:
        return None
    return {"is_real": data["is_real"], "why": data["why"].strip()[:300],
            "confidence": str(data["confidence"]).lower()}


def judge(finding: dict[str, Any], *, model: str, base: str = triage.DEFAULT_BASE,
          timeout: float = 120.0, ask: Callable[[str], str] | None = None) -> Verdict:
    """Ask the model about one finding. Any failure degrades instead of guessing."""
    prompt = prompt_for(finding)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    verdict = Verdict(model=model, prompt_sha=digest)
    try:
        if ask is not None:
            text = ask(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            text = str(payload.get("response") or "")
    except Exception as exc:  # noqa: BLE001 - any transport failure is degradation
        verdict.detail = type(exc).__name__ + ": " + str(exc)[:160]
        return verdict
    parsed = parse(text)
    if parsed is None:
        verdict.detail = "answer was not the agreed JSON shape"
        return verdict
    verdict.is_real = parsed["is_real"]
    verdict.why = parsed["why"]
    verdict.confidence = parsed["confidence"]
    verdict.degraded = False
    return verdict


def annotate(report: dict[str, Any], verdicts: dict[str, Verdict], *,
             demote: bool = False) -> dict[str, Any]:
    """A copy of the report carrying the verdicts; severity only ever goes down."""
    out = json.loads(json.dumps(report))
    changed = 0
    for finding in out.get("findings") or []:
        key = str(finding.get("id") or "")
        verdict = verdicts.get(key)
        if verdict is None:
            continue
        finding["ai"] = verdict.as_dict()
        if demote and not verdict.degraded and verdict.is_real is False:
            if finding.get("severity") not in ("info", None):
                finding["severity"] = "info"
                changed += 1
    if changed:
        out["ai_demoted"] = changed
    return out
