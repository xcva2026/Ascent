"""Local-model triage: ask the Ollama model on this machine to summarise a report.

Why a local model and not the cloud: findings contain evidence that is already
redacted, but the URLs and titles still describe someone's infrastructure. A
model that runs on the same box keeps that inside the box.

The module is deliberately thin: it formats a compact prompt, calls
/api/generate, and returns text. It refuses loudly when Ollama is not running
instead of pretending an empty answer is a verdict.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

DEFAULT_BASE = "http://127.0.0.1:11434"

#: Answer bounds for /api/generate. A small local model can slip into a
#: repetition loop and keep generating until the whole context is full - on CPU
#: that reads as a hang, trips the caller's timeout, and keeps the model busy for
#: every later request. 1024 tokens still covers a full summary/explanation.
GENERATE_OPTIONS = {"num_predict": 1024, "temperature": 0.2}


def bounded_payload(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Add answer bounds to a generate request unless the caller set options."""
    if path == "/api/generate" and "options" not in payload:
        return {**payload, "options": dict(GENERATE_OPTIONS)}
    return payload


class TriageUnavailable(RuntimeError):
    """Ollama is not reachable, or returned no text."""


def _post(base: str, path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    data = json.dumps(bounded_payload(path, payload)).encode("utf-8")
    request = urllib.request.Request(
        base.rstrip("/") + path, data=data,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - loopback only
            return json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        # HTTPError is a URLError subclass, so without this branch a missing model
        # (Ollama answers 404) reads as "cannot reach ollama" and sends the user to
        # check a service that is running perfectly well.
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:200]
        except OSError:
            pass
        model = str(payload.get("model") or "")
        if exc.code == 404 and model:
            hint = ""
            try:
                hint = "; installed: " + ", ".join(models(base=base, timeout=3.0)[:6])
            except TriageUnavailable:
                pass
            raise TriageUnavailable(
                f"ollama has no model named {model!r}{hint}"
            ) from exc
        raise TriageUnavailable(f"ollama answered HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TriageUnavailable("cannot reach ollama at " + base + ": " + str(exc)) from exc


def models(base: str = DEFAULT_BASE, timeout: float = 5.0) -> list[str]:
    try:
        endpoint = base.rstrip("/") + "/api/tags"
        with urllib.request.urlopen(endpoint, timeout=timeout) as response:  # noqa: S310
            data = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raise TriageUnavailable(
            f"ollama answered HTTP {exc.code} on {endpoint}"
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TriageUnavailable("cannot reach ollama at " + base + ": " + str(exc)) from exc
    return [str(item.get("name")) for item in data.get("models", [])]


LANG_LABEL = {"zh": "Chinese", "ja": "Japanese", "en": "English"}


def build_prompt(report: dict[str, Any], limit: int = 20, lang: str = "en") -> str:
    findings = report.get("findings") or []
    rows = []
    for finding in findings[:limit]:
        rows.append("- [" + str(finding.get("severity")).upper() + "] "
                    + str(finding.get("check")) + " "
                    + str(finding.get("title")) + " :: " + str(finding.get("url")))
    label = LANG_LABEL.get(lang, "English")
    return (
        "You are triaging a web security scan. Findings, worst first:\n"
        + "\n".join(rows)
        + "\n\nWrite three short sections in the language of the titles: "
        "1) which findings to fix today and why; 2) which are probably false "
        "positives and what to check; 3) which need a human to reproduce. "
        "Do not invent findings that are not in the list. Answer in " + label + "."
    )


def build_finding_prompt(finding: dict[str, Any], lang: str = "en") -> str:
    label = LANG_LABEL.get(lang, "English")
    return (
        "Explain this single web security finding to an engineer, then give the "
        "smallest fix. Say plainly if the evidence looks insufficient.\n"
        "check: " + str(finding.get("check")) + "\n"
        "severity: " + str(finding.get("severity")) + "\n"
        "url: " + str(finding.get("url")) + "\n"
        "title: " + str(finding.get("title")) + "\n"
        "summary: " + str(finding.get("summary")) + "\n"
        "evidence: " + json.dumps(finding.get("evidence") or {}, ensure_ascii=False)[:1500]
        + "\n\nAnswer in " + label + "."
    )


def explain(finding: dict[str, Any], model: str, base: str = DEFAULT_BASE,
            lang: str = "en", timeout: float = 120.0) -> str:
    payload = _post(base, "/api/generate",
                    {"model": model, "prompt": build_finding_prompt(finding, lang),
                     "stream": False}, timeout)
    text = str(payload.get("response") or "").strip()
    if not text:
        raise TriageUnavailable("ollama returned an empty answer for model " + model)
    return text


def triage(report: dict[str, Any], model: str, base: str = DEFAULT_BASE,
           limit: int = 20, timeout: float = 120.0, lang: str = "en") -> str:
    prompt = build_prompt(report, limit=limit, lang=lang)
    payload = _post(base, "/api/generate",
                    {"model": model, "prompt": prompt, "stream": False}, timeout)
    text = str(payload.get("response") or "").strip()
    if not text:
        raise TriageUnavailable("ollama returned an empty answer for model " + model)
    return text


__all__ = ["DEFAULT_BASE", "GENERATE_OPTIONS", "TriageUnavailable", "bounded_payload",
           "build_finding_prompt", "build_prompt", "explain", "models", "triage"]
