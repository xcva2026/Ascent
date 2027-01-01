"""Model-assisted surface mining: read what the regexes were not told to look for.

Every other extractor in this project is a regex somebody wrote: API paths inside
script quotes, form fields, links. A comment that says "staging: https://stg-
internal/api/v1", a TODO naming an endpoint, a debug page listing routes - none of
that matches a pattern, and all of it is real surface.

The contract here is narrower than a check: the model returns *surface items*, never
findings. An item that is wrong costs nothing - it goes into the inventory and the
crawler either finds something or does not. That is the whole reason this layer is
safe to run without evidence rules.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from lowhunt import triage

__all__ = ["Item", "MAX_ITEMS", "mine", "parse", "prompt_for"]

#: How many items one page may contribute. A model asked for "everything" will
#: invent a hundred things; twenty keeps the inventory honest.
MAX_ITEMS = 20

#: A param name the rest of the pipeline can use.
_PARAM = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,39}$")
#: A path that could be an endpoint.
#: A path that could be an endpoint. Query and fragment are allowed: a miner that
#: dropped them would lose the parameters, which are the interesting half.
_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]{1,180}$")

PROMPT_HEAD = (
    "Read the page text below and list concrete pieces of attack surface that a "
    "regex would miss: endpoints, API paths, parameter names, internal hostnames, "
    "credentials left in comments.\n"
    "Answer with ONE JSON object and nothing else:\n"
    '{"items": [{"kind": "endpoint|param|host|secret", "value": "..."}]}\n'
    "Rules: only values explicitly present in the text; no guesses, no explanations; "
    "an empty list is a valid answer.\n\n"
)


@dataclass(frozen=True, slots=True)
class Item:
    kind: str
    value: str


def prompt_for(text: str, *, limit: int = 12_000) -> str:
    return PROMPT_HEAD + "page text:\n" + text[:limit]


def _accept(kind: str, value: str) -> Item | None:
    """Only shapes the rest of the pipeline can consume survive this."""
    kind = str(kind or "").strip().lower()
    value = str(value or "").strip()
    if not value or len(value) > 200:
        return None
    if kind == "endpoint":
        if value.startswith(("http://", "https://")):
            return Item("endpoint", value)
        return Item("endpoint", value) if _PATH.match(value) else None
    if kind == "param":
        return Item("param", value) if _PARAM.match(value) else None
    if kind in ("host", "secret"):
        return Item(kind, value)
    return None


def parse(text: str) -> list[Item]:
    """Validated items from the model's answer; empty list when the shape is wrong."""
    body = (text or "").strip()
    start, end = body.find("{"), body.rfind("}")
    if start < 0 or end <= start:
        return []
    try:
        data = json.loads(body[start:end + 1])
    except ValueError:
        return []
    rows = data.get("items") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    out: list[Item] = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        item = _accept(row.get("kind"), row.get("value"))
        if item is None or (item.kind, item.value) in seen:
            continue
        seen.add((item.kind, item.value))
        out.append(item)
        if len(out) >= MAX_ITEMS:
            break
    return out


def mine(text: str, *, model: str, base: str = triage.DEFAULT_BASE,
         timeout: float = 120.0, ask: Callable[[str], str] | None = None,
         limit: int = 12_000) -> tuple[list[Item], str]:
    """(items, prompt digest). Any failure yields no items - never a guess."""
    prompt = prompt_for(text, limit=limit)
    digest = hashlib.sha256(prompt.encode("utf-8")).hexdigest()[:16]
    try:
        if ask is not None:
            answer = ask(prompt)
        else:
            payload = triage._post(base, "/api/generate",
                                   {"model": model, "prompt": prompt, "stream": False},
                                   timeout)
            answer = str(payload.get("response") or "")
    except Exception:  # noqa: BLE001 - mining is optional, silence is correct
        return [], digest
    return parse(answer), digest
