"""Quantities that should never be negative, accepted into state.

A form that takes a number and the server that stores it agree on one thing: the
value is trusted. Sending -1 is the cheapest way to ask whether anything between
the form and the total checks the sign.

The proof is narrow on purpose: the response must come back 200 and echo the value
that was sent. An endpoint that silently ignores the field is not a finding - it is
an endpoint that does not take that field.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Fields whose sign matters. A name outside this list has no obvious meaning and
#: guessing at semantics is how a scanner reports nonsense.
NUMERIC = re.compile(r"(qty|quantity|amount|count|units|price|total|seats|tickets)",
                     re.I)

#: Words that mean the server rejected the value despite the 200.
REJECTED = ("invalid", "error", "must be", "positive", "negative not", "denied")


def numeric_fields(names: Iterable[str]) -> list[str]:
    return [name for name in names if NUMERIC.search(name or "")]


@register
class NegativeQuantityCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-BUSL-001",
        name="Negative quantity accepted into state",
        severity=Severity.MEDIUM,
        summary=(
            "A numeric field that decides money or stock accepts a negative value: the "
            "request comes back 200 and the response echoes what was sent. Nothing "
            "between the form and the stored total checks the sign, so a negative "
            "quantity becomes a credit."
        ),
        remediation=(
            "Validate the domain, not the type: a quantity is a positive integer with an "
            "upper bound, and the server checks it before the value reaches the total."
        ),
        cwe=("CWE-20", "CWE-840"),
        owasp=("A04:2021",),
        tags=("business-logic", "validation", "server-side"),
        cost=4,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        candidates = [slot for slot in slots(subject, max_params=3)
                      if slot.method == "POST"]
        if not candidates or ctx.budget_left < 4:
            return []
        slot = candidates[0]
        field_names = [name for _, name in slot.fields] or [slot.name]
        targets = numeric_fields(field_names) or [slot.name]
        name = targets[0]
        endpoint, kwargs = deliver(slot, "-1", subject.url)
        payload = dict(kwargs.get("data") or {})
        payload[name] = "-1"
        kwargs["data"] = payload
        endpoint = urljoin(subject.url, endpoint)
        snapshot = await ctx.request(slot.method, endpoint, cache=False, **kwargs)
        if snapshot is None or snapshot.error or snapshot.status != 200:
            return []
        body = snapshot.text(20_000)
        if "-1" not in body:
            return []                     # ignored, not accepted
        if any(word in body.lower() for word in REJECTED):
            return []                     # 200 with a rejection is still a rejection
        return [self.finding(
            url=subject.url,
            summary=(
                "Sending " + name + "=-1 to " + endpoint + " came back 200 and the "
                "response carries the value that was sent. Nothing checks the sign, so "
                "a negative quantity reaches the total."
            ),
            confidence=Confidence.FIRM,
            evidence=Evidence(
                request=snapshot.request.render(),
                response=body[:400],
                matched=(name + "=-1",),
                note="accepted and echoed; whether it credits money needs the business "
                     "rule, not this scan",
            ),
            slot="negqty:" + name,
            title="Negative " + name + " accepted",
            field=name,
        )]

