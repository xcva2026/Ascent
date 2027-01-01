"""XPath injection, told by the XPath engine refusing the expression.

A query is assembled with string concatenation, so a quote ends the literal and
the rest becomes an expression. A malformed expression throws, and the traceback
names the engine. That traceback is the evidence this check reports.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, page_budget, quote_of, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Engine failures that only appear once the expression was malformed.
XPATH_ERRORS: tuple[tuple[str, str], ...] = (
    ("Java XPathException", r"javax\.xml\.xpath|XPathExpressionException"),
    ("lxml XPathEvalError", r"XPathEvalError|lxml\.etree\.XPath"),
    (".NET XPathException", r"System\.Xml\.XPath|XPathException"),
    ("invalid XPath", r"invalid (?:xpath|XPath) (?:expression|query)"),
    ("unterminated literal", r"unterminated (?:string )?literal"),
    ("XPath syntax error", r"XPath.*syntax error|syntax error.*XPath"),
)

#: Quote-breakers: close the string literal, then assert a condition that is true.
PAYLOADS = (
    "' or '1'='1",
    "'] | //* | a['",
    "' and count(/*)>0 and '1'='1",
)


def signature(body: str) -> tuple[str, str] | None:
    for label, pattern in XPATH_ERRORS:
        match = re.search(pattern, body)
        if match:
            return label, match.group(0)[:120]
    return None


@register
class XPathInjectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-XPT-001",
        name="XPath expression injection",
        severity=Severity.HIGH,
        summary=(
            "A parameter is concatenated into an XPath expression. A value carrying "
            "a quote ends the literal and the engine errors on the result, which the "
            "baseline response does not contain. The same concatenation lets a "
            "predicate select every node, bypassing whatever the query filtered for."
        ),
        remediation=(
            "Pass values as variables (XPath variables / parameterised queries) rather "
            "than building the expression as text, and reject values containing quotes "
            "and brackets before they reach the engine."
        ),
        cwe=("CWE-643",),
        owasp=("A03:2021",),
        tags=("xpath", "injection", "server-side"),
        cost=8,
    )

    MAX_PARAMS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_text:
            return []
        targets = slots(subject, max_params=self.MAX_PARAMS)
        if not targets:
            return []
        baseline = subject.snapshot.text(60_000)
        if signature(baseline):
            return []
        budget = page_budget(ctx, "xpath", subject.url, 2)
        findings: list[Finding] = []

        for slot in targets:
            if not budget.take():
                break
            for payload in PAYLOADS:
                if ctx.budget_left <= 2:
                    return findings
                endpoint, kwargs = deliver(slot, payload, subject.url)
                endpoint = urljoin(subject.url, endpoint)
                try:
                    snap = await ctx.request(slot.method, endpoint,
                                             cache=False, **kwargs)
                except Exception:  # noqa: S110 - one broken slot must not stop us
                    continue
                if snap is None or snap.error or not snap.is_text:
                    continue
                body = snap.text(60_000)
                found = signature(body)
                if not found:
                    continue
                label, matched = found
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter " + slot.name + " reaches an XPath expression: a "
                        "quote-breaking value made the engine fail (" + label + ")."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, matched) or matched,
                        matched=(matched,),
                        note=label + " appeared only after the XPath payload",
                    ),
                    slot="xpath:" + slot.name,
                    title="XPath injection in " + slot.name,
                    payload=payload,
                    location=slot.location,
                ))
                break
        return findings

