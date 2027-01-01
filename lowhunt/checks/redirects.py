"""Open redirect.

An open redirect is low severity on its own and high leverage in a chain: it
lends the victim domain's credibility to a phishing link, and it defeats naive
allowlist checks in SSO/OAuth flows.

Three shapes are checked, in decreasing order of confidence:

1. ``Location`` points at the attacker host            -> confirmed open redirect
2. ``Location`` is protocol-relative (``//evil``)       -> confirmed, still follows
3. the attacker URL appears in the body as a redirect target (meta refresh, JS)
   -> tentative, DOM/SW-mediated redirect

Parameter names are ranked before probing, so a `?utm_source=` query does not
burn requests that `?next=` deserves.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import param_names, with_params

_RANKED = (
    "url", "uri", "next", "continue", "returnurl", "return_url", "return", "returnto",
    "redirect", "redirect_uri", "redirecturl", "redirect_url", "callback", "callBackUrl",
    "dest", "destination", "goto", "go", "target", "link", "out", "forward", "to",
    "redir", "view", "ref", "ref_", "back", "backurl", "image", "file", "page",
)
_RANK = {name: i for i, name in enumerate(_RANKED)}

_META_REFRESH = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url=([^"'>\s]+)""",
    re.I,
)
_JS_ASSIGN = re.compile(
    r"""(?:location(?:\.href)?|window\.location)\s*=\s*["']([^"']{4,300})["']""",
    re.I,
)


@register
class OpenRedirectCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-RDR-001",
        name="Open redirect",
        severity=Severity.MEDIUM,
        summary=(
            "A request parameter controls the destination of a redirect. Attackers "
            "use the trusted domain to make phishing links convincing and to bypass "
            "allowlists in OAuth/SSO `redirect_uri` validation."
        ),
        remediation=(
            "Do not accept absolute URLs. Map an opaque key to a server-side table of "
            "allowed destinations, or accept only relative paths after rejecting "
            "`//`, `/\\`, and any value with a scheme. Validate after decoding, once."
        ),
        cwe=("CWE-601",),
        owasp=("A01:2021",),
        tags=("redirect", "client-side"),
        cost=12,
    )

    #: Cap the work per target so a link-heavy site cannot dominate the scan - but keep
    #: it above the page budget (12..max_pages), or the check silently stops looking at
    #: page 9 and the miss looks like "no open redirect here" instead of "not examined".
    MAX_URLS = 24

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = param_names(subject.url)
        if not names:
            return []
        if not self._interesting(names):
            return []
        if not ctx.claim("open-redirect.urls", self.MAX_URLS):
            return []

        marker_host = f"{ctx.fresh_token('r')}.example.invalid"
        probe_base = f"https://{marker_host}"

        # Prefer the highest-ranked parameter present on this URL.
        ranked = sorted(names, key=lambda n: _RANK.get(n.lower(), 999))
        candidates = ranked[:3]

        findings: list[Finding] = []
        for name in candidates:
            for payload, label in (
                (f"{probe_base}/", "absolute https URL"),
                (f"//{marker_host}/", "protocol-relative URL"),
            ):
                tainted = with_params(subject.url, {name: payload})
                snap = await ctx.get(tainted, cache=False, follow=False)
                if snap is None or snap.error:
                    continue

                location = snap.location or ""
                if 300 <= snap.status < 400 and location:
                    host = (urlsplit(location).hostname or "").lower()
                    if host == marker_host:
                        findings.append(self.finding(
                            url=subject.url,
                            summary=(
                                f"Parameter `{name}` drives the redirect target: a "
                                f"{label} in `{name}` produced "
                                f"`Location: {location}`."
                            ),
                            confidence=Confidence.CONFIRMED,
                            evidence=Evidence(
                                request=snap.request.render(),
                                response=snap.render_response(400),
                                matched=(f"location: {location}",),
                                note=f"Payload used: {payload}",
                            ),
                            slot=f"open-redirect:{name}:{label}",
                            title=f"Open redirect via `{name}`",
                        ))
                        break

                if snap.status == 200 and snap.is_html:
                    body = snap.text(120_000)
                    hit = None
                    for pattern in (_META_REFRESH, _JS_ASSIGN):
                        for match in pattern.finditer(body):
                            candidate = match.group(1)
                            if marker_host in candidate:
                                hit = candidate
                                break
                        if hit:
                            break
                    if hit:
                        findings.append(self.finding(
                            url=subject.url,
                            summary=(
                                f"Parameter `{name}` is reflected into a client-side "
                                f"redirect (`{hit[:80]}`)."
                            ),
                            severity=Severity.LOW,
                            confidence=Confidence.TENTATIVE,
                            evidence=Evidence(
                                request=snap.request.render(),
                                matched=(hit,),
                                note="Redirect happens in the browser, so exploitation "
                                     "depends on whether the value is sanitised further "
                                     "down the chain.",
                            ),
                            slot=f"client-redirect:{name}:{label}",
                            title=f"Client-side redirect sink via `{name}`",
                        ))
                        break
            if findings:
                break
        return findings

    @staticmethod
    def _interesting(names: list[str]) -> bool:
        """Cheap gate: only URLs whose parameters look navigation-related."""
        low = {n.lower() for n in names}
        if low & set(_RANK):
            return True
        # unknown names are still worth one probe if there are few of them
        return len(names) <= 2
