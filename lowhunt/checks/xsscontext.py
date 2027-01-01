"""Reflection that reaches a context the browser parses.

LH-XSS-001 stops at "the characters survived". This one answers the next
question, and only when the answer is yes: did the payload land somewhere the
parser will act on - a text position with its own tag, or an attribute value the
payload closed first?

Three payloads, each aimed at one context, and the classifier in
lowhunt.reflection decides. A reflection in a comment or a URL is not reported
here: LH-XSS-001 already covers it, at the severity it deserves.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urljoin

from lowhunt import reflection
from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: (label, template). The token is substituted so every probe carries a unique
#: marker; a shared marker would match an earlier response and prove nothing.
PROBES = (
    ("markup", "<lh{token}>"),
    ("attribute", chr(34) + "><lh{token}>"),
    ("script", "</script><lh{token}>"),
)


@register
class ExecutableReflectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-XSS-002",
        name="Reflection reaches an executable context",
        severity=Severity.HIGH,
        summary=(
            "A request parameter is reflected into a position the browser parses as "
            "markup: text content that receives the payload tag, or an attribute the "
            "payload closes before adding its own. Unlike a bare reflection, no "
            "further condition has to hold for the response to be scripted."
        ),
        remediation=(
            "Encode on output for the exact context: HTML entity encoding in text and "
            "attribute values, JS string escaping inside script blocks. Add a CSP "
            "with a nonce as defence in depth."
        ),
        cwe=("CWE-79",),
        owasp=("A03:2021",),
        tags=("xss", "client-side", "reflection", "injection"),

        cost=6,
    )

    MAX_PARAMS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_html:
            return []
        targets = slots(subject, max_params=self.MAX_PARAMS)
        if not targets:
            return []
        token = ctx.fresh_token("xs")
        findings: list[Finding] = []
        seen: set[str] = set()

        for slot in targets:
            if slot.name in seen:
                continue
            seen.add(slot.name)
            for label, template in PROBES:
                if ctx.budget_left <= 2:
                    return findings
                payload = template.replace("{token}", token)
                endpoint, kwargs = deliver(slot, payload, subject.url)
                endpoint = urljoin(subject.url, endpoint)
                try:
                    snap = await ctx.request(slot.method, endpoint,
                                             cache=False, **kwargs)
                except Exception:  # noqa: S110 - one broken slot must not stop us
                    continue
                if snap is None or snap.error or not snap.is_text:
                    continue
                body = snap.text(400_000)
                if payload not in body:
                    continue
                landing = reflection.classify(body, payload)
                if not landing.executable:
                    continue
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter `" + slot.name + "` reflects a `" + label
                        + "` payload into " + landing.kind + ": " + landing.reason + "."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=landing.excerpt or payload,
                        matched=(payload,),
                        note="classified context: " + landing.kind,
                    ),
                    slot="xss-exec:" + slot.name + ":" + label,
                    title="Reflected input executes in " + landing.kind + " context",
                    context=landing.kind,
                    payload=payload,
                ))
                break                   # one working breakout per parameter is enough
        return findings

