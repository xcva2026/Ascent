"""API documentation accidentally published.

A published OpenAPI/Swagger document is the highest-value reconnaissance artefact
available: every route, every parameter, every enum, every deprecated endpoint
that was never removed. It is not a vulnerability by itself, which is why this
is Info/Low - but it converts "guess the API" into "read the API".

Detection requires a content marker, not just a 200, because ``/docs`` is an
extremely common route on unrelated applications.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

_CANDIDATES: tuple[tuple[str, tuple[bytes, ...]], ...] = (
    ("/openapi.json", (b'"openapi"', b'"paths"')),
    ("/swagger.json", (b'"swagger"', b'"paths"')),
    ("/api/openapi.json", (b'"openapi"', b'"paths"')),
    ("/api/swagger.json", (b'"swagger"', b'"paths"')),
    ("/v2/api-docs", (b'"swagger"', b'"definitions"')),
    ("/v3/api-docs", (b'"openapi"', b'"paths"')),
    ("/api-docs", (b'"swagger"', b'"openapi"')),
    ("/swagger-ui.html", (b"swagger-ui",)),
    ("/swagger/index.html", (b"swagger-ui",)),
    ("/api-docs/swagger-config", (b'"url"', b'"configUrl"')),
    ("/redoc", (b"redoc",)),
    ("/.well-known/openapi.json", (b'"openapi"',)),
)

_SPEC_HINT = re.compile(r'"(openapi|swagger)"\s*:\s*"', re.I)


@register
class ApiDocsExposureCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-DOC-001",
        name="API documentation published",
        severity=Severity.LOW,
        summary=(
            "A machine-readable API description (OpenAPI/Swagger) or its interactive "
            "UI is reachable without authentication. It enumerates every endpoint, "
            "parameter and schema - including deprecated routes that often kept "
            "their weaker authorization checks after the replacement shipped."
        ),
        remediation=(
            "Serve API documentation only in non-production builds, or behind "
            "authentication. If the schema must be public (open API), review it for "
            "internal-only and deprecated operations before publishing."
        ),
        cwe=("CWE-200", "CWE-1059"),
        owasp=("A05:2021",),
        tags=("apidocs", "disclosure", "recon"),
        cost=13,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        findings: list[Finding] = []
        for path, markers in _CANDIDATES:
            if ctx.budget_left <= 2:
                break
            snap = await ctx.get(ctx.url(path), cache=False, headers={"Accept": "*/*"})
            if snap is None or snap.error or snap.status != 200:
                continue
            body = snap.body[:200_000]
            if not all(marker in body for marker in markers):
                continue

            endpoints = 0
            payload = snap.json()
            if isinstance(payload, dict):
                paths = payload.get("paths")
                if isinstance(paths, dict):
                    endpoints = len(paths)

            findings.append(self.finding(
                url=ctx.url(path),
                summary=(
                    f"`{path}` returns an API description"
                    + (f" covering {endpoints} path(s)" if endpoints else "")
                    + "."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=snap.render_response(800),
                    matched=tuple(m.decode("latin-1", "replace") for m in markers),
                    note="Schema markers matched, not merely a 200 status.",
                ),
                slot=f"apidocs:{path}",
                title=f"API documentation exposed at {path}",
            ))
            break                       # one confirmed document is enough
        return findings

#: Public alias. A second check has to find the same document before it can probe
#: the parameters the document names; duplicating the candidate list would let the
#: two drift apart the first time a new location is added.
CANDIDATES = _CANDIDATES
