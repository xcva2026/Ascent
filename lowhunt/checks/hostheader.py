"""Host header handling.

When an application builds absolute URLs, password-reset links or cache keys
from the ``Host`` header without validating it, an attacker can:

* poison a shared cache so every visitor is redirected to the attacker host,
* receive the victim's password-reset token by triggering the reset with a
  forged Host,
* or route the request to an unintended virtual host (routing-based authz bugs).

The probe is a safe reflection test: send a Host the site does not own and look
for it echoed in ``Location`` or in the body. It does not attempt to obtain a
reset token.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target
from lowhunt.utils import excerpt_around


@register
class HostHeaderInjectionCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-HST-001",
        name="Host header reflected (cache poisoning / reset poisoning)",
        severity=Severity.LOW,
        summary=(
            "A forged `Host` header is echoed into the response, either in a redirect "
            "`Location` or in the document body. If that value reaches a cache key or "
            "a password-reset link, an attacker can redirect every visitor or harvest "
            "reset tokens."
        ),
        remediation=(
            "Serve only configured hostnames (nginx: explicit `server_name` with a "
            "default reject block). Build absolute URLs from configuration, never from "
            "the request. Add `Host` to the cache key, or reject mismatches at the edge."
        ),
        cwe=("CWE-644", "CWE-20"),
        owasp=("A03:2021",),
        tags=("hostheader", "cache", "misconfig"),
        cost=4,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        token = ctx.fresh_token("hh")
        forged = f"{token}.example.invalid"
        snap = await ctx.get(
            subject.root,
            headers={
                "Host": forged,
                "X-Forwarded-Host": forged,
                "X-Forwarded-Server": forged,
            },
            cache=False,
        )
        if snap is None or snap.error:
            return []

        location = snap.location or ""
        body = snap.text(120_000) if snap.is_text else ""

        hits: list[str] = []
        matched: list[str] = []
        if forged in location:
            hits.append("Location")
            matched.append(f"location: {location[:200]}")
        if forged in body:
            hits.append("body")
            snippet = excerpt_around(body, forged, 120)
            matched.append(snippet)

        if not hits:
            return []

        # A literal echo in a 400 "unknown host" page is not a vulnerability.
        if snap.status in (400, 421) and "Location" not in hits:
            return []

        confidence = Confidence.CONFIRMED if "Location" in hits else Confidence.TENTATIVE
        return [self.finding(
            url=subject.root,
            summary=(
                f"A forged Host header is reflected in the {', '.join(hits)}"
                + (" of a redirect." if "Location" in hits else ".")
            ),
            confidence=confidence,
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(500),
                matched=tuple(matched),
                note=f"Forged value: {forged}",
            ),
            slot=f"host-reflection-{'-'.join(hits)}",
            detail=(
                "The application used the request's Host header to construct an "
                "absolute URL. Chase this by testing a password-reset flow and by "
                "checking whether the poisoned response is cached."
            ),
        )]
