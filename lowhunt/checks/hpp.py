"""HTTP parameter pollution: which occurrence does the application believe?

Two components read the same query string and disagree about duplicates: a WAF
or a signing layer takes the first value, the framework behind it takes the last.
The scanner cannot see the WAF, so this check does not claim a bypass. It answers
the one question it can answer with evidence - which occurrence the application
used - and reports that at low severity, because the answer is what decides
whether a duplicate is a bypass primitive on this target.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import page_budget
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import param_names


def duplicate(url: str, name: str, first: str, second: str) -> str:
    """Append a second occurrence of name, keeping everything else in place."""
    separator = "&" if "?" in url else "?"
    pair = name + "=" + first + "&" + name + "=" + second
    base, _, query = url.partition("?")
    kept = [piece for piece in query.split("&")
            if piece and piece.split("=", 1)[0] != name]
    tail = "&".join(kept + [pair])
    return base + (("?" + tail) if tail else "")


@register
class ParameterPollutionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HPP-001",
        name="Duplicate parameter: the application evaluates one occurrence",
        severity=Severity.LOW,
        summary=(
            "A parameter sent twice is evaluated by the application, and the value it "
            "keeps is the one a front-end control may not have inspected. This is not a "
            "vulnerability by itself: it is the property that decides whether parameter "
            "pollution can bypass a filter in front of this application."
        ),
        remediation=(
            "Reject requests that repeat a parameter, or normalise to a single value "
            "before any validation runs. Make sure the component that validates and the "
            "component that reads the value resolve duplicates the same way."
        ),
        cwe=("CWE-235",),
        owasp=("A03:2021",),
        tags=("hpp", "injection", "client-side"),
        cost=5,
    )

    MAX_PARAMS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = [name for name in param_names(subject.url) if len(name) < 40][:self.MAX_PARAMS]
        if not names or not subject.snapshot.is_text:
            return []
        budget = page_budget(ctx, "hpp", subject.url, 2)
        findings: list[Finding] = []

        for name in names:
            if not budget.take():
                break
            if ctx.budget_left <= 2:
                return findings
            first = "lhp1" + ctx.fresh_token("h")
            second = "lhp2" + ctx.fresh_token("h")
            snapshot = await ctx.get(duplicate(subject.url, name, first, second),
                                     cache=False)
            if snapshot is None or snapshot.error or not snapshot.is_text:
                continue
            body = snapshot.text(60_000)
            used_first = first in body
            used_second = second in body
            if not used_first and not used_second:
                continue
            kept = "the first" if used_first and not used_second else (
                "the last" if used_second and not used_first else "both")
            findings.append(self.finding(
                url=subject.url,
                summary=(
                    "Parameter " + name + " was sent twice and the application used "
                    + kept + " occurrence. Any filter that resolves duplicates the "
                    "other way inspects a value the application never reads."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snapshot.request.render(),
                    response=body[:600],
                    matched=(first, second),
                    note="duplicate parameter: application kept " + kept,
                ),
                slot="hpp:" + name,
                title="Duplicate parameter on " + name + " resolves to " + kept,
                kept=kept,
            ))
        return findings

