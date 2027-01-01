"""Parameters that only the published API description knows about.

Why this is not a duplicate of the disclosure check. LH-DOC-001 says "the schema
is public". This one says something a crawler cannot: the schema names
parameters that appear in no link and no form - a POST body field on an endpoint
that JavaScript calls, a query parameter the UI builds at runtime. Those are
exactly the parameters a black-box crawler never sees, which makes them the most
likely to still reflect input unescaped.

The probe is deliberately shallow. One unique marker per parameter, one request,
and a finding only when the raw marker comes back in the response body: an
escaping endpoint returns entities instead and the test fails cleanly. Same stance
as LH-XSS-001 - a reflection is a precondition, not an exploit.
"""

from __future__ import annotations

import json
import secrets
from typing import Iterable
from urllib.parse import urlencode

from lowhunt.checks.apidocs import CANDIDATES
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target
from lowhunt.openapi import Spec, parse_text

#: Parameters probed per document. A spec can name hundreds; eight proves the
#: pipeline without turning a recon check into a fuzzer.
MAX_PROBES = 8

#: Locations reachable without inventing a URL shape.
PROBEABLE = ("query", "form", "json")


def _ordered(specs: list[Spec]) -> list[Spec]:
    """Required parameters first, then the rest, in document order."""
    usable = [s for s in specs if s.location in PROBEABLE]
    return sorted(usable, key=lambda s: 0 if s.required else 1)


@register
class SpecParameterReflectionCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-DOC-003",
        name="Spec-declared parameter reflects input",
        severity=Severity.LOW,
        summary=(
            "A parameter named only in the published API description is echoed back "
            "without HTML escaping. Nothing links to it, so it is routinely missed by "
            "validation added to the endpoints a human happens to test."
        ),
        remediation=(
            "Encode every reflected value for its output context. If the schema must be "
            "public, keep it in step with the implementation: an advertised parameter "
            "that nobody tests is an advertised weakness."
        ),
        cwe=("CWE-79", "CWE-116"),
        owasp=("A03:2021",),
        tags=("apidocs", "reflection", "recon"),
        cost=9,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        findings: list[Finding] = []
        for path, markers in CANDIDATES:
            if ctx.budget_left <= MAX_PROBES:
                break
            snap = await ctx.get(ctx.url(path), headers={"Accept": "*/*"})
            if snap is None or snap.error or snap.status != 200:
                continue
            body = snap.body[:200_000]
            if not all(marker in body for marker in markers):
                continue
            specs = _ordered(parse_text(body.decode("utf-8", "replace")))
            if not specs:
                continue
            # One document is the whole surface statement. A target that serves the
            # same spec at four conventional paths must not be probed four times.
            for spec in specs[:MAX_PROBES]:
                if ctx.budget_left <= 1:
                    break
                hit = await self._probe(ctx, spec)
                if hit is not None:
                    findings.append(hit)
            break
        return findings

    async def _probe(self, ctx: CheckContext, spec: Spec) -> Finding | None:
        """Send one marker into one declared parameter and look for it returned."""
        marker = "<lhm" + secrets.token_hex(4) + ">"
        url = ctx.url(spec.path)
        if spec.location == "query":
            target = url + ("&" if "?" in url else "?") + urlencode({spec.name: marker})
            snap = await ctx.get(target)
        elif spec.location == "form":
            snap = await ctx.request(spec.method or "POST", url, data={spec.name: marker})
        else:
            # data= carries the payload; the transport only sends what it is given
            # there (body= merely makes the request non-coalescable).
            snap = await ctx.request(
                spec.method or "POST", url,
                data=json.dumps({spec.name: marker}),
                headers={"Content-Type": "application/json"},
            )
        if snap is None or snap.error or snap.status >= 500:
            return None
        if marker.encode() not in snap.body:
            return None
        summary = (
            "The API description declares " + spec.location + " parameter "
            + "`" + spec.name + "` on " + spec.method + " " + spec.path
            + ", and that parameter returns the sent markup unescaped."
        )
        return self.finding(
            url=snap.request.url,
            summary=summary,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(600),
                matched=(marker,),
                note="Unique marker echoed verbatim; an escaping endpoint returns entities.",
            ),
            slot="specparam:" + spec.key,
            title="Spec parameter " + spec.name + " reflects input",
        )
