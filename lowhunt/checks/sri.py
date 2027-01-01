"""Subresource Integrity on cross-origin scripts and stylesheets.

SRI only matters for resources you do not control. A same-origin ``/app.js`` is
covered by the same trust boundary as the page itself, so flagging it would be
noise; a third-party CDN script runs with full access to the origin and, without
``integrity``, silently follows whatever that CDN serves tomorrow.

The check therefore reports *only* cross-origin ``<script src>`` and
``<link rel=stylesheet>`` without an ``integrity`` attribute.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_TAG = re.compile(r"<(script|link)\b([^>]*)>", re.I)
_ATTR = re.compile(r"""([\w:-]+)\s*=\s*["']([^"']*)["']""")


def _attrs(blob: str) -> dict[str, str]:
    return {m.group(1).lower(): m.group(2) for m in _ATTR.finditer(blob)}


@register
class SubresourceIntegrityCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SRI-001",
        name="Cross-origin script or stylesheet without integrity",
        severity=Severity.LOW,
        summary=(
            "A script or stylesheet is loaded from a third-party origin with no "
            "`integrity` attribute. The third party - or anyone who can influence "
            "its response, including a CDN compromise or a DNS hijack on that "
            "domain - executes arbitrary JavaScript in the page context with the "
            "user's session."
        ),
        remediation=(
            "Add `integrity=\"sha384-...\"` (and `crossorigin=\"anonymous\"`) to every "
            "cross-origin script and stylesheet. Automate the hash when vendoring. "
            "Where SRI is impractical, pin the CSP to the exact host and prefer "
            "self-hosting."
        ),
        cwe=("CWE-353", "CWE-829"),
        owasp=("A08:2021",),
        tags=("sri", "third-party", "client-side"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []

        body = subject.text[:400_000]
        if not body:
            return []

        bare: list[str] = []
        for match in _TAG.finditer(body):
            tag = match.group(1).lower()
            attrs = _attrs(match.group(2))

            if tag == "script":
                url = attrs.get("src", "")
            else:
                rel = attrs.get("rel", "").lower()
                if "stylesheet" not in rel:
                    continue
                url = attrs.get("href", "")

            if not url or attrs.get("integrity"):
                continue
            host = (urlsplit(url).hostname or "").lower()
            if not host or ctx.scope.allows_host(host):
                continue          # same-origin (or same site) is not an SRI issue

            bare.append(f"<{tag} … {url}>")

        if not bare:
            return []

        return [self.finding(
            url=subject.url,
            summary=(
                f"{len(bare)} cross-origin subresource(s) load without an "
                "integrity hash."
            ),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                matched=tuple(bare[:12]),
            ),
            slot="sri-missing",
        )]
