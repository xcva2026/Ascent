"""Intrusiveness ladder: passive / safe / intrusive / dangerous.

Severity describes how bad a finding is; intrusiveness describes how much a
*check* may disturb the target. Those are different axes. A high-severity
finding can come from a passive header read, while a Low finding can come from
a state-changing upload probe. Operators running against production need to
choose the latter, and AI agents need a ceiling they cannot raise themselves.

The ladder is conservative: a check is only downgraded to a quieter level when
its implementation is known to stay read-only. Anything uncertain stays at
``safe`` or above, and ``meta.aggressive`` is always ``dangerous``.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Any, Iterable

from lowhunt.checks.base import CheckMeta

LEVELS: tuple[str, ...] = ("passive", "safe", "intrusive", "dangerous")


class SafetyLevel(IntEnum):
    PASSIVE = 0
    SAFE = 1
    INTRUSIVE = 2
    DANGEROUS = 3

    @classmethod
    def parse(cls, raw: Any) -> "SafetyLevel":
        name = str(raw or "dangerous").strip().lower()
        if name in LEVELS:
            return cls[name.upper()]
        raise ValueError(f"unknown safety level {raw!r}; choose from {', '.join(LEVELS)}")

    @property
    def label(self) -> str:
        return self.name.lower()


#: Read-only observations of responses already produced by crawling.
PASSIVE_PREFIXES = frozenset({
    "HDR", "CAC", "COR", "MTD", "HST", "SEC", "FIX", "CKI", "TOK", "TLS",
    "MIX", "INF", "DOC", "GIT", "EML", "JSC", "SRI", "TAKE", "DMP", "CVE",
    "DS", "DES", "ZIP", "PROTO", "WS", "API", "GQL", "ATB",
})

#: Active but non-destructive probes (crafted GET/POST, path discovery).
SAFE_PREFIXES = frozenset({
    "EXP", "NUC", "FRM", "INF", "AUT", "OAU", "SRI", "SEC", "CSR", "IDR",
})

#: Probes that send attack-shaped payloads or touch application state.
INTRUSIVE_PREFIXES = frozenset({
    "XSS", "SQL", "LFI", "SST", "SRF", "XXE", "CMDI", "LDAP", "NOSQL",
    "DESER", "XPT", "RDR", "CRL", "SMGL", "HPP", "BUSL", "RPL", "RACE",
    "MASS", "UPL", "FIL", "TOK", "AUT", "OAU", "IDR", "CSR", "ATB",
})

#: Probes that can write, delete, or deliberately trigger server-side effects.
DANGEROUS_PREFIXES = frozenset({
    "XXE", "UPL", "RPL", "DESER", "MASS", "SQL", "CMDI", "SST", "RACE",
})

#: Methods allowed at each rung. Higher rungs include all lower rungs.
METHODS_BY_LEVEL: dict[SafetyLevel, frozenset[str]] = {
    SafetyLevel.PASSIVE: frozenset({"GET", "HEAD", "OPTIONS"}),
    SafetyLevel.SAFE: frozenset({"GET", "HEAD", "OPTIONS", "POST"}),
    SafetyLevel.INTRUSIVE: frozenset({"GET", "HEAD", "OPTIONS", "POST",
                                     "PUT", "DELETE", "PATCH", "TRACE", "TRACK"}),
    SafetyLevel.DANGEROUS: frozenset({"GET", "HEAD", "OPTIONS", "POST",
                                      "PUT", "DELETE", "PATCH", "TRACE", "TRACK",
                                      "CONNECT", "PROPFIND", "MKCOL", "MOVE", "COPY"}),
}

DANGEROUS_TAGS = frozenset({"aggressive", "exploit", "destructive", "write", "mutation"})


class SafetyBlocked(Exception):
    """Raised when a request would exceed the configured intrusiveness ceiling."""


def classify_check(meta: CheckMeta) -> SafetyLevel:
    """Conservatively place one check on the intrusiveness ladder."""
    tags = {str(t).lower() for t in meta.tags}
    if meta.aggressive or (tags & DANGEROUS_TAGS):
        return SafetyLevel.DANGEROUS
    prefix = meta.id.split("-")[1] if "-" in meta.id else ""
    if prefix in DANGEROUS_PREFIXES:
        return SafetyLevel.INTRUSIVE if meta.cost <= 0 else SafetyLevel.DANGEROUS
    if prefix in INTRUSIVE_PREFIXES:
        return SafetyLevel.INTRUSIVE
    if prefix in PASSIVE_PREFIXES and not meta.aggressive:
        return SafetyLevel.PASSIVE
    if prefix in SAFE_PREFIXES:
        return SafetyLevel.SAFE
    if meta.cost > 10:
        return SafetyLevel.INTRUSIVE
    return SafetyLevel.SAFE


def method_allowed(method: str, level: SafetyLevel | str) -> bool:
    ceiling = SafetyLevel.parse(level) if not isinstance(level, SafetyLevel) else level
    return str(method or "").strip().upper() in METHODS_BY_LEVEL[ceiling]


def assert_method_allowed(method: str, level: SafetyLevel | str) -> None:
    if not method_allowed(method, level):
        ceiling = SafetyLevel.parse(level) if not isinstance(level, SafetyLevel) else level
        raise SafetyBlocked(
            f"{method.upper()} is not permitted at safety level {ceiling.label} "
            f"(allowed: {', '.join(sorted(METHODS_BY_LEVEL[ceiling]))})"
        )


def allowed_checks(metas: Iterable[CheckMeta], ceiling: SafetyLevel | str) -> list[CheckMeta]:
    limit = SafetyLevel.parse(ceiling) if not isinstance(ceiling, SafetyLevel) else ceiling
    return [m for m in metas if classify_check(m) <= limit]


def distribution(metas: Iterable[CheckMeta]) -> dict[str, int]:
    counts = {name: 0 for name in LEVELS}
    for meta in metas:
        counts[classify_check(meta).label] += 1
    return counts


def render_report(metas: Iterable[CheckMeta]) -> str:
    counts = distribution(metas)
    lines = [
        "# Intrusiveness ladder",
        "",
        "| Level | Methods allowed | Checks |",
        "|---|---|---:|",
    ]
    for name in LEVELS:
        level = SafetyLevel[name.upper()]
        methods = ", ".join(sorted(METHODS_BY_LEVEL[level]))
        lines.append(f"| {name} | {methods} | {counts[name]} |")
    lines.append("")
    lines.append("Default for the CLI is `dangerous` (no behaviour change); "
                 "the MCP server defaults to `safe`.")
    return "\n".join(lines)


__all__ = [
    "DANGEROUS_PREFIXES",
    "DANGEROUS_TAGS",
    "INTRUSIVE_PREFIXES",
    "LEVELS",
    "METHODS_BY_LEVEL",
    "PASSIVE_PREFIXES",
    "SAFE_PREFIXES",
    "SafetyBlocked",
    "SafetyLevel",
    "allowed_checks",
    "assert_method_allowed",
    "classify_check",
    "distribution",
    "method_allowed",
    "render_report",
]
