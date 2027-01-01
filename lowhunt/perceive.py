"""Reading a surface into a short list of rules worth running.

The planner failed for a boring reason: it was handed four hundred check ids and
picked one that had nothing to do with the site. Asking a model to choose from a
list that size is not planning, it is a lottery with a prompt attached.

This layer is the missing half: it reads what the crawl actually saw - the stack,
the parameter names, the paths, the forms - and narrows the registry to the rules
that could plausibly fire here. Deterministic, testable, and cheap: no model is
needed to decide that a site with a search box deserves the reflection rules.

The model may still reorder the short list; it no longer builds it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

__all__ = ["Decision", "MAX_CANDIDATES", "for_surface", "score"]

#: How many checks to hand downstream. Small enough that an ordering choice is a
#: judgement, large enough that a real finding is unlikely to be excluded.
MAX_CANDIDATES = 24

#: Parameter names that mean "this value is echoed or queried somewhere".
_INPUT_NAMES = ("q", "query", "search", "s", "term", "name", "msg", "message",
                "comment", "text", "id", "user", "username", "email", "url", "next",
                "redirect", "file", "path", "page", "template", "tpl")
#: Path fragments that mean "an API is here".
_API_HINTS = ("/api", "/rest", "/graphql", "/v1", "/v2", "/internal", "/admin",
              "/upload", "/search", "/login", "/logout")
#: Families that need a login to mean anything.
_NEEDS_AUTH = ("LH-ATHN-", "LH-SESS-", "LH-AUT-", "LH-IDR-")

#: Families that are worth running on every response, whatever the surface says.
#: Leaving them out would make the short list a filter, and a filter that drops the
#: header rules from every scan is a bug wearing a heuristic.
_ALWAYS = ("HDR", "CKI", "TLS", "MTD", "INF")


@dataclass(slots=True)
class Decision:
    families: dict[str, int] = field(default_factory=dict)     # family -> score
    checks: list[tuple[int, str]] = field(default_factory=list)  # (score, id)
    why: dict[str, str] = field(default_factory=dict)

    def ids(self) -> list[str]:
        return [check_id for score, check_id in self.checks if score > 0]

    def as_dict(self) -> dict[str, object]:
        return {"families": self.families, "ids": self.ids(), "why": self.why}


def _family(check_id: str) -> str:
    parts = str(check_id).split("-")
    return parts[1] if len(parts) > 2 else "?"


def score(summary: dict, check_id: str) -> tuple[int, str]:
    """(score, reason) for one check against one surface. Zero means "no opinion"."""
    family = _family(check_id)
    params = [str(item).lower() for item in (summary.get("params") or [])]
    endpoints = [str(item).lower() for item in (summary.get("endpoints") or [])]
    forms = int(summary.get("forms") or 0)
    tech = [str(item).lower() for item in (summary.get("tech") or [])]
    total = 0
    reasons: list[str] = []

    if any(name in _INPUT_NAMES for name in params) and family in (
            "XSS", "SQL", "SST", "LFI", "SRF", "CMD", "LDAP", "XPT", "NOSQL", "HPP"):
        total += 3
        reasons.append("input parameters present")
    if any(hint in path for path in endpoints for hint in _API_HINTS):
        if family in ("DOC", "COR", "TOK", "MTD", "CAC"):
            total += 2
            reasons.append("api-ish path in the inventory")
    if forms and family in ("CSR", "FRM", "MASS", "RACE", "BUSL"):
        total += 2
        reasons.append("forms on the page")
    if tech and family in ("NUC", "EXP", "INF"):
        total += 1
        reasons.append("stack identified: " + ", ".join(tech[:3]))
    if summary.get("authenticated") and check_id.startswith(_NEEDS_AUTH):
        total += 2
        reasons.append("a session is available")
    if not total and family in _ALWAYS:
        total = 1
        reasons.append("relevant on any site")
    return total, "; ".join(reasons)


def for_surface(summary: dict, available: Iterable[str]) -> Decision:
    """The checks worth ordering, scored against this surface."""
    decision = Decision()
    scored: list[tuple[int, str]] = []
    for check_id in available:
        value, reason = score(summary, check_id)
        if value > 0:
            scored.append((value, check_id))
            decision.why[check_id] = reason
            decision.families[_family(check_id)] = decision.families.get(
                _family(check_id), 0) + value
    scored.sort(key=lambda row: (-row[0], row[1]))
    decision.checks = scored[:MAX_CANDIDATES]
    return decision
