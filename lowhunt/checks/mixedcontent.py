"""Mixed content on HTTPS pages.

An ``https://`` page that loads a subresource over ``http://`` loses the
padlock, and - more importantly - that plaintext request is the injection point
for a network attacker. Script and stylesheet references are the sharp edge
(active mixed content); images and fonts are blocked by modern browsers but
still leak the request metadata.

Only absolute ``http://`` URLs to a *different* host are reported: same-host
``http://`` links are usually an SSG bug rather than a live request, and are
downgraded to INFO.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_TAG_ATTR = re.compile(
    r"""<(script|link|img|iframe|form|object|embed|source|video|audio|track)\b[^>]*?"""
    r"""\b(href|src|action|data)\s*=\s*["'](http://[^"'>\s]+)["']""",
    re.I,
)

_ACTIVE = {"script", "iframe", "object", "embed", "form", "link"}


@register
class MixedContentCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-MIX-001",
        name="Mixed active content on an HTTPS page",
        severity=Severity.LOW,
        summary=(
            "The page is served over HTTPS but pulls subresources over plaintext "
            "HTTP. Active subresources (scripts, iframes, form actions) are "
            "blocked by browsers or, where allowed, executable by any network "
            "attacker positioned between the client and the origin."
        ),
        remediation=(
            "Reference every subresource with a protocol-relative or absolute HTTPS "
            "URL, then enforce it with `Content-Security-Policy: "
            "upgrade-insecure-requests; block-all-mixed-content`."
        ),
        cwe=("CWE-319", "CWE-311"),
        owasp=("A02:2021",),
        tags=("transport", "client-side"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        if ctx.target.scheme != "https":
            return []

        body = subject.text[:400_000]
        if not body:
            return []

        active: list[tuple[str, str]] = []
        passive: list[tuple[str, str]] = []
        for match in _TAG_ATTR.finditer(body):
            tag, _attr, url = match.group(1).lower(), match.group(2), match.group(3)
            host = (urlsplit(url).hostname or "").lower()
            entry = (tag, url)
            if tag in _ACTIVE:
                active.append(entry)
            elif host and ctx.scope.allows_host(host) is False:
                passive.append(entry)

        if not active and not passive:
            return []

        findings: list[Finding] = []
        if active:
            rendered = [f"<{t} … {u}>" for t, u in active[:12]]
            findings.append(self.finding(
                url=subject.url,
                summary=(
                    f"{len(active)} active subresource(s) are loaded over plaintext "
                    "HTTP on an HTTPS page."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    matched=tuple(rendered),
                ),
                slot="mixed-active",
            ))
        if passive:
            rendered = [f"<{t} … {u}>" for t, u in passive[:12]]
            findings.append(self.finding(
                url=subject.url,
                summary=f"{len(passive)} passive subresource(s) are loaded over plaintext HTTP.",
                severity=Severity.INFO,
                confidence=Confidence.FIRM,
                evidence=Evidence(matched=tuple(rendered)),
                slot="mixed-passive",
            ))
        return findings
