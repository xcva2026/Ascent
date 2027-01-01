"""Authentication bypass through path and header tricks.

A gate that matches the exact path is not a gate. Front controllers, proxies and
framework routers disagree about trailing slashes, case, dot segments and the
X-Original-URL family of headers, so a request the gate rejects may still reach
the handler.

This check proves the disagreement instead of guessing: it first records that the
canonical path really is refused without a session, then asks for variants. A
variant that answers 200 where the canonical form answered 401 is the finding.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

#: Path shapes a gate may normalise differently from the router behind it.
PATH_VARIANTS = (
    ("trailing slash", "{path}/"),
    ("dot segment", "{path}/."),
    ("path parameter", "{path}/..;/{name}"),
    ("upper case", "{upper}"),
)

#: Headers that make some proxies route somewhere else than they authorise.
HEADER_VARIANTS = (
    ("X-Original-URL", {"X-Original-URL": "{path}"}),
    ("X-Rewrite-URL", {"X-Rewrite-URL": "{path}"}),
)


@register
class AuthBypassCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-ATB-001",
        name="Authentication gate bypassed by a path or header variant",
        severity=Severity.HIGH,
        summary=(
            "A protected path refuses an unauthenticated request in its canonical "
            "form and answers 200 in a variant - a trailing slash, a dot segment, a "
            "different case, or a routing header. Two components disagree about which "
            "request they are looking at, and the one that checks is not the one that "
            "serves."
        ),
        remediation=(
            "Normalise the path before authorising and serve the normalised form; deny "
            "by default at the router, not at the controller; strip routing headers at "
            "the edge unless the proxy is the only writer."
        ),
        cwe=("CWE-288", "CWE-436"),
        owasp=("A01:2021",),
        tags=("auth", "bypass", "server-side"),
        cost=9,
    )

    MAX_PATHS = 2

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        raw = getattr(ctx.config, "auth", None) or {}
        paths = [str(p) for p in (raw.get("protected_paths") or [])][:self.MAX_PATHS]
        if not paths or ctx.budget_left <= 6:
            return []
        findings: list[Finding] = []
        for path in paths:
            url = urljoin(subject.origin + "/", path.lstrip("/"))
            base = await ctx.get(url, cache=False, anonymous=True)
            if base is None or base.error or base.status not in (401, 403):
                continue                  # not a gate: nothing to bypass
            name = path.rstrip("/").rsplit("/", 1)[-1] or "x"
            for label, template in PATH_VARIANTS:
                if ctx.budget_left <= 2:
                    return findings
                variant = template.format(path=url.rstrip("/"), name=name,
                                          upper=url.rstrip("/").upper())
                hit = await self._probe(ctx, variant, {}, base, path, label)
                if hit is not None:
                    findings.append(hit)
            for label, headers in HEADER_VARIANTS:
                if ctx.budget_left <= 2:
                    return findings
                concrete = {k: v.format(path=path) for k, v in headers.items()}
                hit = await self._probe(ctx, url, concrete, base, path, label)
                if hit is not None:
                    findings.append(hit)
        return findings

    async def _probe(self, ctx, url: str, headers: dict, base, path: str,
                     label: str) -> Finding | None:
        snap = await ctx.get(url, headers=headers or None, cache=False, anonymous=True)
        if snap is None or snap.error or snap.status not in (200, 204):
            return None
        return self.finding(
            url=url,
            summary=(
                "The gate refuses " + path + " without a session (" + str(base.status)
                + ") but answers " + str(snap.status) + " for the " + label
                + " variant. The component that checks and the component that serves "
                "do not agree on which request this is."
            ),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(600),
                matched=(str(base.status) + " -> " + str(snap.status),),
                note="canonical path refused, " + label + " variant served",
            ),
            slot="atb:" + path + ":" + label,
            title="Auth bypass via " + label + " on " + path,
            variant=label,
            baseline_status=base.status,
        )

