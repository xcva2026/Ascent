"""Command injection, proved by output rather than by timing.

Two proofs, both of which put a value in the response that only a shell could
have produced:

* an echo of a token that did not exist before the request - works even when the
  command is not `id`, and does not depend on the OS;
* the output of `id`, which is the classic evidence and needs no token.

No timing check here. A sleep proves the command ran only if the network is
stable, the server is not under load and nothing else was slow; a scanner that
cannot reproduce its own finding by hand is worse than one that reports fewer.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, page_budget, quote_of, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: The id command, as every Unix prints it. Anchored on the uid= form so a page
#: that merely discusses uid numbers does not match.
ID_OUTPUT = re.compile(r"uid=\d+\([^)]{0,32}\)\s+gid=\d+")

#: Separators that end the previous command in a shell. Each is paired with the
#: same echo payload: whichever separator the sink uses, one of them lands.
SEPARATORS = (";", "|", "&&", "\n")


def echo_payload(separator: str, token: str) -> str:
    return separator + "echo " + token


@register
class CommandInjectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CMDI-001",
        name="Command injection (output proven)",
        severity=Severity.HIGH,
        summary=(
            "A request parameter reaches a shell. The response contains output only a "
            "shell could produce: a token the scanner just invented, echoed back by "
            "the injected command, or the uid/gid line of the id command. Either is "
            "arbitrary command execution as the web user."
        ),
        remediation=(
            "Never build a command line from request data. Use an argument vector "
            "(subprocess without shell=True), pass values as separate arguments, and "
            "allowlist the values that reach an executable."
        ),
        cwe=("CWE-78",),
        owasp=("A03:2021",),
        tags=("cmdi", "injection", "rce", "server-side"),
        cost=10,
    )

    MAX_PARAMS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_text:
            return []
        targets = slots(subject, max_params=self.MAX_PARAMS)
        if not targets:
            return []
        baseline = subject.snapshot.text(60_000)
        budget = page_budget(ctx, "cmdi", subject.url, 2)
        findings: list[Finding] = []

        for slot in targets:
            if not budget.take():
                break
            token = "lhc" + ctx.fresh_token("c")
            attempt = await self._probe_echo(ctx, subject, slot, token, baseline)
            if attempt is not None:
                findings.append(attempt)
                continue
            classic = await self._probe_id(ctx, subject, slot, baseline)
            if classic is not None:
                findings.append(classic)
        return findings

    async def _send(self, ctx, subject, slot, payload: str):
        endpoint, kwargs = deliver(slot, payload, subject.url)
        endpoint = urljoin(subject.url, endpoint)
        try:
            snapshot = await ctx.request(slot.method, endpoint, cache=False, **kwargs)
        except Exception:  # noqa: S110 - one broken slot must not stop the check
            return None, payload
        return snapshot, payload

    async def _probe_echo(self, ctx, subject, slot, token: str,
                          baseline: str) -> Finding | None:
        """Ask the shell to echo a token; the token coming back is the proof."""
        if token in baseline:
            return None                   # a coincidence would not be evidence
        for separator in SEPARATORS:
            if ctx.budget_left <= 2:
                return None
            payload = echo_payload(separator, token)
            snap, payload = await self._send(ctx, subject, slot, payload)
            if snap is None or snap.error or not snap.is_text:
                continue
            body = snap.text(60_000)
            if token not in body:
                continue
            # A sink that echoes the whole payload contains the token too, and that
            # is a reflection, not execution. The shell prints the token alone, so
            # finding the separator+command text back is proof of no shell.
            if payload in body:
                continue
            return self.finding(
                url=subject.url,
                summary=(
                    "Parameter " + slot.name + " is executed by a shell: the response "
                    "contains a token that exists nowhere else, echoed by the command "
                    "the parameter injected."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=quote_of(body, token) or token,
                    matched=(token,),
                    note="echo output from a fresh token; only a shell can produce it",
                ),
                slot="cmdi:" + slot.name,
                title="Command injection in " + slot.name,
                payload=payload,
                location=slot.location,
            )
        return None

    async def _probe_id(self, ctx, subject, slot, baseline: str) -> Finding | None:
        """The classic: send id and read its uid/gid line out of the response."""
        if ID_OUTPUT.search(baseline):
            return None
        for separator in SEPARATORS:
            if ctx.budget_left <= 2:
                return None
            payload = separator + "id"
            snap, payload = await self._send(ctx, subject, slot, payload)
            if snap is None or snap.error or not snap.is_text:
                continue
            body = snap.text(60_000)
            match = ID_OUTPUT.search(body)
            if not match:
                continue
            return self.finding(
                url=subject.url,
                summary=(
                    "Parameter " + slot.name + " is executed by a shell: the response "
                    "contains the uid/gid line of the id command."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=quote_of(body, match.group(0)) or match.group(0),
                    matched=(match.group(0),),
                    note="id output appeared only after the injected command",
                ),
                slot="cmdi-id:" + slot.name,
                title="Command injection in " + slot.name + " (id output)",
                payload=payload,
                location=slot.location,
            )
        return None

