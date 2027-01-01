"""Reflected-input detection (the premise of reflected XSS).

This check deliberately stops one step short of firing ``alert(1)``. It injects
a unique marker wrapped in the three characters that matter for escaping
(``' " <``) and then asks a single question: did the response echo them
verbatim?

* all three survive  -> the sink applies no encoding at all   (LOW, confirmed)
* only the marker survives -> some encoding happens, but the reflection point
  still exists and is worth a human's ten minutes              (INFO, firm)

Reporting it this way keeps the check honest: a marker that survives in a JSON
body is not an XSS, and claiming otherwise is how scanners get muted. The report
says "unescaped reflection", the triager decides whether a sink reaches it.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt import reflection
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from urllib.parse import urljoin

from lowhunt.inject import deliver, slots
from lowhunt.utils import excerpt_around


@register
class ReflectedInputCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-XSS-001",
        name="Unescaped reflection of request input",
        severity=Severity.LOW,
        summary=(
            "A request parameter is echoed into the response without HTML encoding. "
            "The three characters that matter for breaking out of an attribute or "
            "text node (`'`, `\"`, `<`) survive verbatim, which is the precondition "
            "for reflected XSS. Whether it is exploitable depends on the sink and on "
            "the CSP, so this is reported as a reflection, not as an XSS."
        ),
        remediation=(
            "Encode on output, context-aware: HTML entity encoding for text and "
            "attributes, JS string escaping inside script blocks, URL encoding inside "
            "`href`/`src`. Enforce a CSP with nonces as defence in depth."
        ),
        cwe=("CWE-79",),
        owasp=("A03:2021",),
        tags=("xss", "client-side", "reflection"),
        # Per page, not per target: one reflection probe per parameter, eight pages
        # observed at most. 14 read like a target-wide figure and mis-sized the reserve.
        cost=4,
    )

    MAX_URLS = 8
    MAX_PARAMS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        targets = slots(subject, max_params=self.MAX_PARAMS)
        if not targets:
            return []
        snap0 = subject.snapshot
        if not snap0.is_html:
            # reflections inside JSON/XML are worth a note but not a finding here;
            # the JSON case is usually inert and generates noise
            return []
        if not ctx.claim("reflection.urls", self.MAX_URLS):
            return []

        token = ctx.fresh_token("xr")
        findings: list[Finding] = []

        for slot in targets:
            name = slot.name
            marker = f"{token}"
            payload = f"{marker}'\"<z>"
            endpoint, kwargs = deliver(slot, payload, subject.url)
            endpoint = urljoin(subject.url, endpoint)
            try:
                snap = await ctx.request(slot.method, endpoint, cache=False, **kwargs)
            except Exception:  # noqa: S112 - a broken slot must not stop the check
                continue
            if snap is None or snap.error or not snap.is_text:
                continue

            body = snap.text(400_000)
            if marker not in body:
                continue

            if payload in body:
                # Where it landed decides what it can do: script code position is a
                # different finding from a quoted attribute value. The context goes
                # in the summary and in meta so a triager does not have to re-derive
                # it from the excerpt.
                landing = reflection.classify(body, payload)
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        f"Parameter `{name}` is reflected verbatim, including all three "
                        "escaping-relevant characters; it lands in "
                        + landing.kind.replace("_", " ") + ": " + landing.reason + "."
                    ),
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=_snippet(body, marker),
                        matched=(payload,),
                        note=(
                            "Payload was `" + payload + "`. The response contains the "
                            "full sequence, so this sink performs no HTML encoding."
                        ),
                    ),
                    slot=f"reflection:{name}:full",
                    title=f"Unescaped reflection in `{name}`",
                    reflection=landing.kind,
                    executable=landing.executable,
                ))
            else:
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        f"Parameter `{name}` is reflected, but escaping is partial "
                        "(`'`, `\"` or `<` was encoded)."
                    ),
                    severity=Severity.INFO,
                    confidence=Confidence.FIRM,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=_snippet(body, marker),
                        matched=(marker,),
                        note=(
                            "Marker survived; at least one of `'`, `\"`, `<` did not. "
                            "Look at the sink before spending more time."
                        ),
                    ),
                    slot=f"reflection:{name}:partial",
                    title=f"Partially escaped reflection in `{name}`",
                ))
            break   # one parameter per URL is enough to establish the sink

        return findings


def _snippet(body: str, marker: str) -> str:
    return excerpt_around(body, marker, 180) or ""
