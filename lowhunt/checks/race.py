"""Race conditions: the same effect applied twice because two requests overlapped.

A check-then-act handler reads a flag, does slow work, then writes. Two requests
arriving together both read the "unused" state, and both proceed. The evidence is
the count: the response says the action succeeded more than once when the design
allows it once.

Concurrency is the probe, not the payload. Five simultaneous requests against an
endpoint that should accept one is enough to expose the window without turning a
scan into a load test.
"""

from __future__ import annotations

import asyncio
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: How many requests fly at once. Five is enough for a check-then-act window and
#: small enough that a healthy server sees a burst, not an attack.
CONCURRENCY = 5

#: Wordings a handler uses when the action was accepted. Deliberately generic: the
#: finding rests on the COUNT of accepted responses, not on this list.
ACCEPTED = ("success", "ok", "accepted", "redeemed", "applied", "done")

#: Words that turn an "accepted" body into a refusal. "already redeemed" contains
#: "redeemed", and counting it as a success would report a race on a correct server.
DENIED = ("already", "error", "failed", "invalid", "denied", "expired", "not found")


def accepted(body: str) -> bool:
    text = body.lower()
    if any(word in text for word in DENIED):
        return False
    return any(word in text for word in ACCEPTED)


@register
class RaceConditionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-RACE-001",
        name="Check-then-act race: one action accepted more than once",
        severity=Severity.MEDIUM,
        summary=(
            "The same state-changing request, sent several times at once, was accepted "
            "more than once. The handler reads its state, acts, then writes, so two "
            "simultaneous requests both saw the pre-act state. Coupons, withdrawals and "
            "vote counters all fail this way."
        ),
        remediation=(
            "Make the transition atomic: a conditional write (compare-and-set), a row "
            "lock, or a unique constraint that rejects the second request. Re-check the "
            "flag after the write, not before it."
        ),
        cwe=("CWE-362", "CWE-367"),
        owasp=("A04:2021",),
        tags=("race", "business-logic", "server-side"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        targets = [slot for slot in slots(subject, max_params=1)
                   if slot.method == "POST"]
        if not targets or ctx.budget_left < CONCURRENCY + 1:
            return []
        slot = targets[0]
        endpoint, kwargs = deliver(slot, "1", subject.url)
        endpoint = urljoin(subject.url, endpoint)

        async def fire():
            try:
                return await ctx.request(slot.method, endpoint, cache=False, **kwargs)
            except Exception:  # noqa: S110 - one failed request is not evidence
                return None

        # Reserve the slots first: without this the burst competes with every other
        # page check for the same semaphore and arrives one request at a time, which
        # is why the window never opened inside a full scan.
        burst = getattr(ctx.transport, "burst", None)
        if burst is None:
            # A transport without a burst channel (the Go sidecar) still gets the
            # probe: the requests may arrive more slowly, which weakens the test but
            # never fabricates a result.
            snaps = await asyncio.gather(*(fire() for _ in range(CONCURRENCY)))
        else:
            async with burst(CONCURRENCY):
                snaps = await asyncio.gather(*(fire() for _ in range(CONCURRENCY)))
        usable = [s for s in snaps if s is not None and not s.error and s.is_text]
        hits = [s for s in usable if s.status == 200 and accepted(s.text(8000))]
        if len(hits) < 2:
            return []                     # one acceptance is the design working
        return [self.finding(
            url=subject.url,
            summary=(
                str(len(hits)) + " of " + str(CONCURRENCY) + " simultaneous requests to "
                + endpoint + " were accepted. The endpoint reads its state before it "
                "acts, so overlapping requests both see the pre-act state."
            ),
            confidence=Confidence.FIRM,
            evidence=Evidence(
                request=hits[0].request.render(),
                response=hits[0].render_response(400),
                matched=(str(len(hits)) + " accepted",),
                note="concurrent identical requests; acceptance counted, not timed",
            ),
            slot="race:" + slot.name,
            title="Race condition accepted the action more than once",
            accepted=len(hits),
            attempts=CONCURRENCY,
        )]

