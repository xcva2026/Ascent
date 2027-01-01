"""Insecure deserialization, told by the parser complaining.

Serialized data reaching a deserialiser is only visible through its reaction: a
truncated or foreign object makes the runtime raise, and the message names the
library. That message, absent from the baseline, is the evidence this check
reports.

No gadget chain is attempted. Proving an object can be forged needs a payload
tailored to the target classes, and a scanner that fires random chains produces
findings nobody can reproduce.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, page_budget, quote_of, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Parser failures that only appear once a serialized object reached the runtime.
DESER_ERRORS: tuple[tuple[str, str], ...] = (
    ("PHP unserialize", r"unserialize\(\)|__PHP_Incomplete_Class|Notice:.*unserialize"),
    ("Java stream", r"java\.io\.(?:InvalidClass|StreamCorrupted|OptionalData|WriteAborted)"),
    ("Python pickle", r"UnpicklingError|_pickle\.|pickle\.loads"),
    (".NET formatter", r"BinaryFormatter|System\.Runtime\.Serialization"),
    ("Ruby Marshal", r"Marshal\.load|TypeError.*marshal"),
)

#: One payload per ecosystem, malformed on purpose: the goal is the raise, not a
#: working object.
PAYLOADS = (
    ("php", 'O:8:"stdClass":1:{s:1:"a";'),
    ("java", "\xac\xed\x00\x05"),
    ("python", "gASVAAAAAA=="),
)


def signature(body: str) -> tuple[str, str] | None:
    for label, pattern in DESER_ERRORS:
        match = re.search(pattern, body, re.I)
        if match:
            return label, match.group(0)[:120]
    return None


@register
class DeserializationSinkCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-DESER-001",
        name="Serialized object reaches a deserialiser",
        severity=Severity.HIGH,
        summary=(
            "A malformed serialized object sent as a parameter makes the runtime raise "
            "its own parser error, which the baseline response does not contain. Data "
            "from a request reaching unserialize/ObjectInputStream/pickle is remote "
            "code execution as soon as a gadget chain exists in the classpath."
        ),
        remediation=(
            "Never deserialise request data. Use a data-only format (JSON) with a schema, "
            "and if a binary format is unavoidable, sign the payload and allowlist the "
            "types the deserialiser may instantiate."
        ),
        cwe=("CWE-502",),
        owasp=("A08:2021",),
        tags=("deserialization", "injection", "server-side"),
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
        budget = page_budget(ctx, "deser", subject.url, 2)
        findings: list[Finding] = []

        for slot in targets:
            if not budget.take():
                break
            for label, payload in PAYLOADS:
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
                error_label, matched = found
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter " + slot.name + " is handed to a deserialiser: a "
                        "malformed " + label + " object made the runtime raise ("
                        + error_label + "), and the baseline has no such error."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, matched) or matched,
                        matched=(matched,),
                        note=error_label + " appeared only after the serialized payload",
                    ),
                    slot="deser:" + slot.name,
                    title="Deserialisation sink in " + slot.name,
                    payload_label=label,
                    location=slot.location,
                ))
                break
        return findings

