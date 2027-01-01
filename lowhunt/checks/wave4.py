"""Wave 4: header conflicts and time-based governance.

Derived from the header sets nuclei's weak-csp / missing-security-headers
templates cover, narrowed to the cases this scanner can prove from one response:

* style-src 'unsafe-inline' - the policy looks strict and is not;
* X-Frame-Options and CSP frame-ancestors disagreeing - browsers pick one, the
  team believes the other;
* a preflight that allows any header while credentials are on the table;
* a security.txt whose Expires date has passed (RFC 9116: expired means invalid).
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity, Target


@register
class StyleUnsafeInlineCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-022", name="CSP allows inline styles", severity=Severity.LOW,
        summary=("style-src contains 'unsafe-inline'. CSS injection then becomes possible "
                 "wherever an input reaches a style attribute, which is a common way to "
                 "leak data through attribute selectors."),
        remediation="Use style-src 'self' plus hashes or nonces for inline styles.",
        cwe=("CWE-693",), owasp=("A05:2021",), tags=("headers", "csp"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        policy = subject.snapshot.header("content-security-policy").lower()
        for directive in policy.split(";"):
            is_style = directive.strip().startswith(("style-src", "style-src-elem"))
            if is_style and "unsafe-inline" in directive:
                return [self.finding(
                    url=subject.url,
                    summary="style-src allows unsafe-inline.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(response="CSP: " + directive.strip()[:160]),
                    slot="csp-style-inline", title="CSP allows inline styles",
                )]
        return []


@register
class FramePolicyConflictCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-023", name="X-Frame-Options contradicts frame-ancestors",
        severity=Severity.LOW,
        summary=("X-Frame-Options says one thing and CSP frame-ancestors says another. "
                 "Modern browsers follow frame-ancestors and ignore XFO, so the team is "
                 "usually enforcing the weaker of the two without knowing it."),
        remediation="Keep frame-ancestors as the single source of truth and drop XFO, "
                    "or make both agree.",
        cwe=("CWE-1021",), owasp=("A05:2021",), tags=("headers", "clickjacking"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        xfo = subject.snapshot.header("x-frame-options").strip().upper()
        policy = subject.snapshot.header("content-security-policy")
        match = re.search(r"frame-ancestors([^;]*)", policy, re.I)
        if not xfo or not match:
            return []
        ancestors = match.group(1).strip()
        deny = xfo == "DENY" or xfo.startswith("ALLOW-FROM")
        csp_deny = ancestors in ("'none'", "none")
        if deny == csp_deny:
            return []
        return [self.finding(
            url=subject.url,
            summary="XFO says " + xfo + " while frame-ancestors says " + ancestors[:60] + ".",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="X-Frame-Options: " + xfo + "\nCSP: frame-ancestors " + ancestors),
            slot="frame-conflict", title="Frame policy conflict",
        )]


@register
class PreflightAnyHeaderCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-COR-006", name="Preflight allows any header with credentials",
        severity=Severity.MEDIUM,
        summary=("Access-Control-Allow-Headers is * and credentials are allowed. Any origin "
                 "may send Authorization or custom auth headers, so the API cannot tell a "
                 "first-party call from a third-party one."),
        remediation="List the headers the API needs; never combine * with credentials.",
        cwe=("CWE-942",), owasp=("A05:2021",), tags=("cors",), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        headers = subject.snapshot.header("access-control-allow-headers").strip()
        creds = subject.snapshot.header("access-control-allow-credentials").strip().lower()
        if headers != "*" or creds != "true":
            return []
        return [self.finding(
            url=subject.url,
            summary="Preflight allows every header with credentials.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Access-Control-Allow-Headers: *\n"
                                       "Access-Control-Allow-Credentials: true"),
            slot="cors-any-header", title="CORS allows any header with credentials",
        )]


@register
class ExpiredSecurityTxtCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-INF-018", name="security.txt has expired", severity=Severity.INFO,
        summary=("The Expires date in security.txt is in the past. RFC 9116 says such a "
                 "file is invalid, so researchers are told to ignore the one channel the "
                 "site published for reports."),
        remediation="Regenerate security.txt with an Expires under a year away and alert "
                    "before it lapses.",
        cwe=("CWE-1059",), owasp=("A05:2021",), tags=("governance", "disclosure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        snap = await ctx.get(subject.root + ".well-known/security.txt", cache=False)
        if snap is None or snap.error or not snap.is_text or snap.status != 200:
            return []
        body = snap.text(20_000)
        match = re.search(r"^Expires:\s*(.+)$", body, re.M | re.I)
        if not match:
            return []
        raw = match.group(1).strip()
        parsed = None
        try:
            parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return []
        now = dt.datetime.now(dt.timezone.utc)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        if parsed >= now:
            return []
        return [self.finding(
            url=subject.root + ".well-known/security.txt",
            summary="Expires " + raw + " is in the past.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=body[:200]),
            slot="security-txt-expired", title="security.txt expired",
        )]
