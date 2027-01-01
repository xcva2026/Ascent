"""NoSQL operator injection, told by the driver complaining.

Mongo and its cousins accept operators where a scalar was expected: send
{"$ne": null} into a field compared with a string and the driver either errors
on the type or matches every document. This check reports only the first case,
because it is the one with evidence attached: the error text names the driver,
and the baseline response does not contain it.

The differential case - tautology matches, contradiction does not - produces a
finding only after several requests agree, and mixing the two proofs would make
one severity out of two different things.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, page_budget, quote_of, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Driver and BSON complaints that only appear once an operator reached the query.
#: Kept narrow on purpose: the bare word "bson" matches a library name in a trace.
MONGO_ERRORS: tuple[tuple[str, str], ...] = (
    ("MongoServerError", r"MongoServerError"),
    ("MongoError", r"Mongo(?:DB)?Error"),
    ("duplicate key", r"E11000 duplicate key"),
    ("ObjectId cast", r"(?:failed to )?(?:cast|convert)\w* .{0,40}ObjectId"),
    ("BSON type error", r"bson\.errors\.|BSONTypeError|BSONError"),
)

#: Operator payloads. Three shapes: a not-equal comparison, an ordering one, and
#: $where, which most deployments disable - a refusal is still a signature.
PAYLOADS = (
    chr(123) + chr(34) + "$ne" + chr(34) + ": null" + chr(125),
    chr(123) + chr(34) + "$gt" + chr(34) + ": " + chr(34) + chr(34) + chr(125),
    chr(123) + chr(34) + "$where" + chr(34) + ": " + chr(34) + "1" + chr(34) + chr(125),
)


def signature(body: str) -> tuple[str, str] | None:
    for label, pattern in MONGO_ERRORS:
        match = re.search(pattern, body, re.I)
        if match:
            return label, match.group(0)[:120]
    return None


@register
class NosqlOperatorErrorCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-NOSQL-001",
        name="NoSQL operator reaches the query",
        severity=Severity.HIGH,
        summary=(
            "A JSON operator sent as a parameter value is parsed as part of the query: "
            "the driver answers with its own error, which the baseline response does "
            "not contain. The same trust lets a not-equal operator match every "
            "document and turn an authentication check into a bypass."
        ),
        remediation=(
            "Reject non-scalar values for scalar parameters: cast and validate the "
            "type before it reaches the query, and never pass a request object into "
            "a filter. Disable $where and run the driver with strict type checking."
        ),
        cwe=("CWE-943", "CWE-89"),
        owasp=("A03:2021",),
        tags=("nosql", "injection", "server-side"),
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
            return []                     # the page already shows the error: not ours
        budget = page_budget(ctx, "nosql", subject.url, 2)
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
                        "Parameter " + slot.name + " accepts a JSON operator and the "
                        "driver rejects it (" + label + "). A scalar parameter that "
                        "reaches the query as an object is a NoSQL injection, not a "
                        "validation error."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, matched) or matched,
                        matched=(matched,),
                        note=label + " appeared only after the operator payload",
                    ),
                    slot="nosql:" + slot.name,
                    title="NoSQL operator injection in " + slot.name,
                    payload=payload,
                    location=slot.location,
                ))
                break                     # one operator per parameter is enough
        return findings

