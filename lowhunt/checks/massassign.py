"""Mass assignment: a field the API was never meant to accept, accepted.

The proof is an echo, and the finding says so. Sending {"role": "admin"} to an
endpoint that returns the object it just wrote means the field reached the model;
whether it persisted needs a second look, and the report asks for one instead of
pretending the scan confirmed a privilege escalation.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, page_budget, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Field names that are privileged on most models. Each is paired with a value the
#: application would never choose, so an echo cannot be the default.
PRIVILEGED = (
    ("role", "lhmas"),
    ("is_admin", "true"),
    ("verified", "true"),
)


@register
class MassAssignmentCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-MASS-001",
        name="Unknown field accepted by a write endpoint",
        severity=Severity.MEDIUM,
        summary=(
            "A POST accepts and returns a field that is not part of the documented "
            "input: the object comes back carrying the value that was sent. A model "
            "bound to the request without an allowlist will persist whatever the "
            "client names, including fields that decide privileges."
        ),
        remediation=(
            "Bind requests to an explicit allowlist of writable fields, per role. "
            "Never pass the request body straight into the model, and keep privileged "
            "attributes out of the mass-assignable set."
        ),
        cwe=("CWE-915",),
        owasp=("A01:2021",),
        tags=("mass-assignment", "api", "server-side"),
        cost=6,
    )

    MAX_PARAMS = 1

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_text:
            return []
        targets = [slot for slot in slots(subject, max_params=self.MAX_PARAMS)
                   if slot.method == "POST"]
        if not targets:
            return []
        budget = page_budget(ctx, "mass", subject.url, 1)
        findings: list[Finding] = []

        for slot in targets:
            if not budget.take():
                break
            for field, value in PRIVILEGED:
                if ctx.budget_left <= 2:
                    return findings
                if slot.location == "json":
                    payload = '{"' + slot.name + '": "x", "' + field + '": "' + value + '"}'
                else:
                    payload = "x"
                endpoint, kwargs = deliver(slot, payload, subject.url)
                endpoint = urljoin(subject.url, endpoint)
                if slot.location != "json":
                    # A form slot carries one field at a time; add the privileged one
                    # beside it so the endpoint sees a complete body.
                    data = dict(kwargs.get("data") or {})
                    data[field] = value
                    kwargs["data"] = data
                try:
                    snapshot = await ctx.request(slot.method, endpoint,
                                                 cache=False, **kwargs)
                except Exception:  # noqa: S110 - one broken slot must not stop us
                    continue
                if snapshot is None or snapshot.error or not snapshot.is_text:
                    continue
                body = snapshot.text(60_000)
                if value not in body or field not in body:
                    continue
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        "The endpoint accepted the field " + field + " and returned it "
                        "with the value that was sent. A field outside the documented "
                        "input reached the model; check whether it persists."
                    ),
                    confidence=Confidence.FIRM,
                    evidence=Evidence(
                        request=snapshot.request.render(),
                        response=body[:600],
                        matched=(field + "=" + value,),
                        note="accepted and echoed; persistence not verified by this scan",
                    ),
                    slot="mass:" + slot.name + ":" + field,
                    title="Field " + field + " is mass-assignable",
                    field=field,
                    value=value,
                ))
                break
        return findings

