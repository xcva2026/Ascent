"""Caching semantics of sensitive documents.

Three separable issues, all in the INFO/LOW band:

* a document containing credential fields is cacheable by shared caches,
* the response advertises a cache tier (``X-Cache``, ``CF-Cache-Status``,
  ``Age``) while also carrying personal data, and
* a CORS-permissive response omits ``Vary: Origin``, so a cache can hand one
  origin's response to another.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import (CheckContext, CheckMeta, ObservationCheck,
                                 TargetCheck, register)
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_SENSITIVE_MARKERS = re.compile(
    r"""(type\s*=\s*["']?password|name\s*=\s*["']?(csrf|token|otp|pin)|"""
    r"(account|billing|invoice|profile|settings|admin))""",
    re.I,
)
_CACHE_TIER = ("x-cache", "cf-cache-status", "x-varnish", "x-proxy-cache", "age")


@register
class SensitiveCachingCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CAC-001",
        name="Sensitive document is cacheable",
        severity=Severity.LOW,
        summary=(
            "A page that carries credential fields or personal data can be stored by "
            "shared caches. A misconfigured CDN then serves one user's page - name, "
            "email, partial card, CSRF token - to the next visitor."
        ),
        remediation=(
            "Send `Cache-Control: no-store` (plus `Pragma: no-cache` for ancient "
            "clients) on every authenticated or credential-bearing document, and "
            "verify the CDN honours it rather than overriding with its own TTL."
        ),
        cwe=("CWE-524", "CWE-525"),
        owasp=("A04:2021",),
        tags=("cache", "privacy"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        body = subject.text[:200_000]
        if not _SENSITIVE_MARKERS.search(body):
            return []

        cache_control = snap.header("cache-control").lower()
        has_no_store = "no-store" in cache_control or "private" in cache_control
        tier = next((h for h in _CACHE_TIER if snap.header(h)), "")

        if has_no_store:
            return []
        if not tier and not cache_control:
            # No cache headers at all on an HTML page is normal for a dynamic app;
            # only report when a cache tier is demonstrably in front of us.
            return []

        return [self.finding(
            url=subject.url,
            summary=(
                "Credential/personal markers present, yet the response is cacheable"
                + (f" through `{tier}`" if tier else " (no Cache-Control directive)")
                + f". Cache-Control: {cache_control or '(absent)'}"
            ),
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(400),
                matched=(f"cache-control: {cache_control}" if cache_control else "cache-control absent",
                         *([f"{tier}: {snap.header(tier)}"] if tier else [])),
            ),
            slot="cacheable-sensitive",
        )]


@register
class VaryOriginCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CAC-002",
        name="CORS response omits Vary: Origin",
        severity=Severity.INFO,
        summary=(
            "The response varies its `Access-Control-Allow-Origin` per request but "
            "does not declare `Vary: Origin`. A shared cache can store the response "
            "issued to one origin and replay it to another, handing an attacker a "
            "`Access-Control-Allow-Origin` header they were never granted."
        ),
        remediation=(
            "Whenever ACAO is computed per request, send `Vary: Origin` (and "
            "`Vary: Access-Control-Request-Method` / `-Headers` on preflights). "
            "Alternatively send `Cache-Control: private` on those responses."
        ),
        cwe=("CWE-942",),
        owasp=("A05:2021",),
        tags=("cache", "cors"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []
        acao = snap.header("access-control-allow-origin").strip()
        if not acao or acao == "*":
            return []
        vary = snap.header("vary").lower()
        # A response a shared cache may not store does not need Vary: the two
        # remedies in the remediation text are alternatives, not both. The old
        # condition tested whether the Cache-Control *value* contained the string
        # "cache-control", which is never true - so a correctly marked private
        # response was reported as if it were cacheable.
        cache_control = snap.header("cache-control").lower()
        if "origin" in vary or "private" in cache_control or "no-store" in cache_control:
            return []
        return [self.finding(
            url=subject.url,
            summary="Per-origin ACAO without `Vary: Origin`.",
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(300),
                matched=(f"access-control-allow-origin: {acao}",
                         f"vary: {vary}" if vary else "vary: (absent)"),
            ),
            slot="vary-origin",
            confidence=Confidence.TENTATIVE,
        )]


@register
class CachePoisoningCheck(TargetCheck):
    """An unkeyed header lands in a response a shared cache may keep."""

    meta = CheckMeta(
        id="LH-CAC-007",
        name="Unkeyed header reflected into a cacheable response",
        severity=Severity.MEDIUM,
        summary=("A header the cache ignores (X-Forwarded-Host and friends) appears in the "
                 "body of a response that advertises a cache tier, so the poisoned copy can "
                 "be served to the next visitor."),
        remediation=("Add the header to the cache key, or strip it at the edge before the "
                     "application sees it."),
        cwe=("CWE-444",),
        owasp=("A05:2021",),
        tags=("cache", "injection"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject) -> Iterable[Finding]:
        from lowhunt import cachepoison

        token = ctx.fresh_token("lhc")
        paths = ["/"] + [str(p) for p in (ctx.scratch_get("endpoints.api", ()) or ())][:2]
        for path in paths:
            url = ctx.url(path)
            baseline = await ctx.get(url, cache=False)
            if baseline is None or baseline.error:
                continue
            for header in cachepoison.PROBES[:3]:
                probed = await ctx.get(url, headers={header: token}, cache=False)
                if probed is None or probed.error:
                    continue
                ok, why = cachepoison.verdict(
                    baseline.text(20_000), probed.text(20_000), token,
                    dict(probed.headers.items()))
                if not ok:
                    continue
                return [self.finding(
                    url=url,
                    summary="%s: %s" % (header, why),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(response=probed.render_response(200)),
                    slot=header,
                    header=header,
                    proof="confirmed",
                )]
        return []
