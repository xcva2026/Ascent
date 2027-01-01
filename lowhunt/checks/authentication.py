"""Authenticated vs anonymous: is the page actually protected?

A crawl cannot answer this. It only sees one identity, so "the page rendered" and
"the page is public" look identical. With a session attached, the same check can
ask the question directly:

    GET /admin        with session   -> 200, 4.2 kB
    GET /admin        without cookie -> 200, 4.2 kB   <- authorisation bug

Two guard rails keep the finding credible:

* the anonymous request must return 200, not 401/403/302 - a redirect to /login
  is the correct behaviour and must never be reported;
* the two bodies must be near-identical. A login page that says "please sign in"
  is 200 as well, and comparing the text is what separates it from a leak.
"""

from __future__ import annotations

import asyncio
from typing import Iterable

from lowhunt import auth as auth_module
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.inject import ratio
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target


@register
class AnonymousAccessCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AUT-001",
        name="Protected page reachable without a session",
        severity=Severity.HIGH,
        summary=(
            "A page that the application treats as authenticated content returns the "
            "same body with no session cookie at all. The authorisation decision is "
            "made in the client, or not made at all, so any anonymous visitor can "
            "read it directly."
        ),
        remediation=(
            "Enforce authorisation on the server for every request, not in the "
            "template or the router guard. Deny by default and require an explicit "
            "policy per route."
        ),
        cwe=("CWE-306", "CWE-862"),
        owasp=("A01:2021",),
        tags=("auth", "access-control", "idor"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        try:
            options = auth_module.settings(ctx.config)
        except Exception:
            return []
        paths = options.get("protected_paths") or []
        if not paths:
            return []
        # Without a session on BOTH sides this comparison proves nothing: the two
        # requests are the same anonymous request, so identical bodies are
        # expected rather than suspicious. A failed login must not manufacture a
        # HIGH finding.
        if not ctx.scratch_get("auth.ok", False):
            return []
        findings: list[Finding] = []
        for path in paths[:8]:
            url = path if path.startswith("http") else subject.origin + (
                path if path.startswith("/") else "/" + path
            )
            authenticated = await ctx.get(url, cache=False)
            anonymous = await ctx.get(url, cache=False, anonymous=True)
            if authenticated is None or anonymous is None:
                continue
            if authenticated.error or anonymous.error:
                continue
            if anonymous.status != 200 or authenticated.status != 200:
                continue
            auth_body = authenticated.text(200_000) if authenticated.is_text else ""
            anon_body = anonymous.text(200_000) if anonymous.is_text else ""
            # 80 bytes is enough to rule out an empty stub; a real login page is
            # an order of magnitude larger, and the similarity test does the rest
            if len(anon_body) < 80 or len(auth_body) < 80:
                continue
            if ratio(auth_body, anon_body) < 0.95:
                continue
            findings.append(self.finding(
                url=url,
                summary=(
                    "The same " + str(len(anon_body)) + "-byte body is returned with "
                    "and without a session; the anonymous response is not a login page."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=authenticated.request.render() + "\n--- anonymous ---\n"
                            + anonymous.request.render(),
                    response="authenticated: " + str(len(auth_body)) + " bytes\n"
                             "anonymous:     " + str(len(anon_body)) + " bytes\n"
                             "similarity:    " + format(ratio(auth_body, anon_body), ".3f"),
                    matched=(url,),
                    note="anonymous response was 200 and matched the authenticated body",
                ),
                slot="auth:" + path,
                title="Authenticated page served without a session: " + path,
            ))
        return findings


__all__ = ["AnonymousAccessCheck"]
