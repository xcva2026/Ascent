"""Payload selection that follows the detected stack instead of a fixed list.

Every injection rule ships one list and sends all of it. On a Django site the Spring
payloads are noise, and on a Java site the Jinja ones are - and the request budget is
the thing that runs out first. This module answers one question per family: given
these fingerprints, which payloads are worth sending, and why.

Nothing here sends anything. The table is data, the selection is pure, and the CLI
prints the decision so a human can check the reasoning before a scan uses it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

__all__ = ["Payload", "for_tech", "families", "explain"]

#: family -> [(payload label, expression, expected marker, tech hints)]
#:
#: The hints are lowercase substrings matched against detected technology names.
#: No hint means "always worth trying": a rule with no fingerprint signal still has
#: to send something.
TABLE: dict[str, tuple[tuple[str, str, str, tuple[str, ...]], ...]] = {
    "ssti": (
        ("jinja", "{{7*7}}", "49", ("jinja", "flask", "django", "python", "twig")),
        ("jinja-string", "{{7*'7'}}", "7777777", ("jinja", "flask", "django", "twig")),
        ("jsp-el", "${7*7}", "49", ("jsp", "java", "tomcat", "spring")),
        ("spring-el", "#{7*7}", "49", ("spring", "java", "thymeleaf")),
        ("erb", "<%= 7*7 %>", "49", ("ruby", "rails", "erb")),
        ("smarty", "{7*7}", "49", ("php", "smarty")),
        ("generic-brace", "${7*7}", "49", ()),
    ),
    "sqli": (
        ("error-quote", "'", "", ("php", "mysql", "postgres", "mssql", "python")),
        ("boolean", "' AND '1'='1", "", ()),
        ("mssql-boolean", "' AND 1=1--", "", ("mssql", "iis", "aspnet")),
        ("oracle-boolean", "' AND 1=1--", "", ("oracle",)),
    ),
}


@dataclass(frozen=True, slots=True)
class Payload:
    family: str
    label: str
    expression: str
    marker: str
    reason: str


def families() -> list[str]:
    return sorted(TABLE)


def _norm(values: Iterable[str]) -> list[str]:
    return [str(value).strip().lower() for value in values if str(value).strip()]


def for_tech(tech: Iterable[str], *, family: str = "ssti") -> list[Payload]:
    """Payloads worth sending for this stack, most specific first.

    A payload with no hints is always included: the stack may not be detected at all,
    and a rule that sends nothing because the fingerprint was empty is the worst
    outcome of the three.
    """
    rows = TABLE.get(str(family).lower())
    if not rows:
        return []
    names = _norm(tech)
    matched: list[Payload] = []
    generic: list[Payload] = []
    for label, expression, marker, hints in rows:
        hit = [hint for hint in hints if any(hint in name for name in names)]
        payload = Payload(family=family.lower(), label=label, expression=expression,
                          marker=marker,
                          reason=("matched " + ", ".join(hit)) if hit
                          else ("no fingerprint hint" if not hints else "no match"))
        if hit:
            matched.append(payload)
        elif not hints:
            generic.append(payload)
    if not matched:
        # Nothing was recognised. Narrowing here would be guessing, and a scan that
        # sends one generic payload instead of the table turns a detection into a
        # silent miss - measured, not theorised: the Jinja lab was missed exactly
        # this way. With no signal, send everything and say so.
        return [Payload(family=family.lower(), label=label, expression=expression,
                        marker=marker, reason="no fingerprint signal: full table")
                for label, expression, marker, _hints in rows]
    return matched + generic


def explain(payloads: Iterable[Payload]) -> str:
    lines = []
    for payload in payloads:
        lines.append("%-14s %-18s %-10s %s" % (payload.label, payload.expression,
                                               payload.marker or "-", payload.reason))
    return "\n".join(lines)
