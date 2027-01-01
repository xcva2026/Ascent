"""Transport-security response headers: presence, strength, and known footguns.

Each header is its own finding (``slot`` keeps them apart in the fingerprint),
anchored at the *origin* rather than the page path - a missing CSP is a property
of the site, not of ``/about.html``. That single decision is what stops the
report from listing the same missing header eighty times after a crawl.

Every check here is a pure reader of the snapshot it is handed: no extra
requests, so they can run on every crawled page at zero cost.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity


def _one(item: Finding) -> list[Finding]:
    return [item]


# --------------------------------------------------------------------------- #
# HSTS
# --------------------------------------------------------------------------- #


@register
class MissingHstsCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-001",
        name="Missing HTTP Strict Transport Security",
        severity=Severity.LOW,
        summary=(
            "The response carries no Strict-Transport-Security header, so a single "
            "downgrade (captive portal, hostile Wi-Fi, SSL-strip) silently moves the "
            "victim to plaintext for every subsequent request."
        ),
        remediation=(
            "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on "
            "every HTTPS response. Add `preload` only after the whole domain tree, "
            "including third-party hosts, is HTTPS-only."
        ),
        cwe=("CWE-319", "CWE-523"),
        owasp=("A02:2021", "A05:2021"),
        tags=("headers", "transport", "tls"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if ctx.target.scheme != "https":
            return []
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        if any(k.lower() == "strict-transport-security" for k in snap.headers.keys()):
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="No Strict-Transport-Security header on an HTTPS response.",
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(400),
                note="Checked response headers for `strict-transport-security`; not present.",
            ),
            slot="hsts-missing",
        ))


@register
class WeakHstsCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-002",
        name="HSTS max-age too short or includeSubDomains missing",
        severity=Severity.LOW,
        summary=(
            "HSTS is present but its max-age is under the one-year minimum browsers "
            "require for preload, and/or sub-domains are excluded, leaving "
            "`http://sub.example.com` upgradable by an attacker."
        ),
        remediation="Use `max-age=31536000` (one year) or more, plus `includeSubDomains`.",
        cwe=("CWE-319",),
        owasp=("A02:2021",),
        tags=("headers", "transport", "tls"),
    )

    #: MDN: with `preload`, max-age must be at least one year, and that is also
    #: the value the preload list and every browser vendor recommend.
    MIN_MAX_AGE = 31_536_000
    _MAXAGE = re.compile(r'max-age\s*=\s*"?(\d+)', re.I)

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        value = snap.header("strict-transport-security")
        if not value:
            return []
        match = self._MAXAGE.search(value)
        age = int(match.group(1)) if match else 0
        problems: list[str] = []
        if age < self.MIN_MAX_AGE:
            problems.append(f"max-age is {age}s (< 1 year)")
        if "includesubdomains" not in value.lower():
            problems.append("includeSubDomains is absent")
        if not problems:
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="HSTS policy is weaker than recommended: " + "; ".join(problems) + ".",
            evidence=Evidence(
                request=snap.request.render(),
                response=f"strict-transport-security: {value}",
                matched=(value,),
            ),
            slot="hsts-weak",
            detail="\n".join(f"- {p}" for p in problems),
        ))


# --------------------------------------------------------------------------- #
# Content-Security-Policy
# --------------------------------------------------------------------------- #


@register
class MissingCspCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-003",
        name="Missing Content-Security-Policy",
        severity=Severity.LOW,
        summary=(
            "No Content-Security-Policy header (and no `<meta http-equiv>` fallback) "
            "is present. Without a policy the browser executes any injected script, "
            "so every reflected or stored string bug escalates to full XSS."
        ),
        remediation=(
            "Start in report-only mode with `default-src 'self'`, collect violations, "
            "then enforce. Prefer nonce- or hash-based `script-src` over host "
            "allowlists."
        ),
        cwe=("CWE-693", "CWE-1021"),
        owasp=("A05:2021",),
        tags=("headers", "xss", "client-side"),
    )

    _META_CSP = re.compile(
        r"<meta[^>]+http-equiv\s*=\s*[\"']?content-security-policy", re.I
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not (snap.is_html or snap.content_type == "application/json"):
            return []
        if snap.header("content-security-policy") or snap.header(
            "content-security-policy-report-only"
        ):
            return []
        if snap.is_html and self._META_CSP.search(subject.text[:200_000]):
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="No Content-Security-Policy delivered with this document.",
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(500),
                note="Neither `content-security-policy` nor "
                     "`content-security-policy-report-only` appeared in the response "
                     "headers, and no meta http-equiv tag was found.",
            ),
            slot="csp-missing",
        ))


@register
class WeakCspCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-004",
        name="Content-Security-Policy contains unsafe directives",
        severity=Severity.LOW,
        summary=(
            "The CSP allows constructs that re-enable script execution: "
            "`'unsafe-inline'`, `'unsafe-eval'`, a bare `*`, or `data:` inside a "
            "script/object directive. The header exists but does not mitigate XSS."
        ),
        remediation=(
            "Replace `'unsafe-inline'` with nonces (`'nonce-<random>'`) or hashes, "
            "remove `'unsafe-eval'` (refactor `eval`, `new Function`, string timers), "
            "and never place `*` or `data:` in `script-src`, `object-src` or "
            "`default-src`. Note that `'strict-dynamic'` makes host allowlists inert."
        ),
        cwe=("CWE-693",),
        owasp=("A05:2021",),
        tags=("headers", "xss", "client-side"),
    )

    _SCRIPTISH = {"script-src", "default-src", "object-src", "script-src-elem"}
    #: nuclei's weak-csp template and OWASP agree on this set; blob: and
    #: unsafe-hashes were the two we were missing.
    _BAD_TOKENS = (
        "'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'",
        "data:", "blob:", "http:", "filesystem:",
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        value = snap.header("content-security-policy")
        if not value:
            return []
        low = value.lower()
        problems: list[str] = []
        for directive in low.split(";"):
            tokens = directive.split()
            if not tokens:
                continue
            head = tokens[0]
            if head not in self._SCRIPTISH:
                continue
            for bad in self._BAD_TOKENS:
                if bad in directive:
                    problems.append(f"{head} allows {bad.rstrip(':')}")
            if "*" in tokens[1:]:
                problems.append(f"{head} allows the wildcard source `*`")
        if "object-src" not in low and "default-src" not in low:
            problems.append("neither `object-src` nor `default-src` is declared")
        problems = list(dict.fromkeys(problems))
        if not problems:
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="CSP present but permits " + ", ".join(problems[:3])
                    + (" …" if len(problems) > 3 else "") + ".",
            evidence=Evidence(
                response=f"content-security-policy: {value}",
                matched=tuple(problems),
            ),
            slot="csp-weak",
            detail="\n".join(f"- {p}" for p in problems),
        ))


# --------------------------------------------------------------------------- #
# Clickjacking / MIME sniffing
# --------------------------------------------------------------------------- #


@register
class ClickjackingCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-005",
        name="Clickjacking protection missing",
        severity=Severity.LOW,
        summary=(
            "Neither `X-Frame-Options` nor a CSP `frame-ancestors` directive is set, "
            "so the page can be embedded in a hostile iframe and overlaid with decoy "
            "UI to capture clicks (like, buy, transfer, confirm)."
        ),
        remediation=(
            "Send `Content-Security-Policy: frame-ancestors 'self'` (preferred - it is "
            "the only form that supports allowlists), optionally alongside "
            "`X-Frame-Options: SAMEORIGIN` for legacy clients."
        ),
        cwe=("CWE-1021",),
        owasp=("A05:2021",),
        tags=("headers", "client-side"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        if snap.header("x-frame-options"):
            return []
        if "frame-ancestors" in snap.header("content-security-policy").lower():
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="Framing is unrestricted: no X-Frame-Options and no frame-ancestors.",
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(400),
                note="Framing-related headers absent from the response.",
            ),
            slot="clickjacking",
        ))


@register
class MimeSniffingCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-006",
        name="Missing X-Content-Type-Options: nosniff",
        severity=Severity.LOW,
        summary=(
            "Without `nosniff`, browsers may sniff a response into a different type "
            "than the server declared. A user-uploaded `.txt` can be executed as "
            "HTML/JS when served back, turning any upload into stored XSS."
        ),
        remediation="Send `X-Content-Type-Options: nosniff` on every response.",
        cwe=("CWE-693", "CWE-79"),
        owasp=("A05:2021",),
        tags=("headers", "client-side", "upload"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        value = snap.header("x-content-type-options").strip()
        if value.lower() == "nosniff":
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary=(
                "X-Content-Type-Options is absent."
                if not value
                else f"X-Content-Type-Options has unexpected value {value!r}."
            ),
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(300),
            ),
            slot="nosniff",
        ))


# --------------------------------------------------------------------------- #
# Referrer / Permissions / isolation
# --------------------------------------------------------------------------- #


@register
class ReferrerPolicyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-007",
        name="Missing or permissive Referrer-Policy",
        severity=Severity.INFO,
        summary=(
            "Referrer information can leak internal paths, query strings and "
            "sometimes tokens to third parties the page links to or embeds."
        ),
        remediation=(
            "Send `Referrer-Policy: strict-origin-when-cross-origin` (sane default) "
            "or `no-referrer` for token-bearing pages."
        ),
        cwe=("CWE-200",),
        owasp=("A01:2021",),
        tags=("headers", "privacy"),
    )

    #: exact policy tokens, never substring matches - `strict-origin-when-cross-
    #: origin` CONTAINS `origin-when-cross-origin` and must not be flagged
    _WEAK = frozenset({"unsafe-url", "no-referrer-when-downgrade", "origin-when-cross-origin"})

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        value = snap.header("referrer-policy").strip().lower()
        if not value:
            return _one(self.finding(
                url=ctx.origin,
                summary="No Referrer-Policy header.",
                evidence=Evidence(response=snap.render_response(300)),
                slot="referrer-policy",
            ))
        # a comma-separated list is legal; browsers honour the last valid token
        tokens = [t.strip() for t in value.split(",") if t.strip()]
        effective = tokens[-1] if tokens else ""
        if effective not in self._WEAK:
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary=f"Referrer-Policy is permissive: {effective!r}.",
            evidence=Evidence(
                response=f"referrer-policy: {value}",
                matched=(effective,),
            ),
            slot="referrer-policy",
            confidence=Confidence.TENTATIVE,
        ))


@register
class PermissionsPolicyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-008",
        name="Missing Permissions-Policy",
        severity=Severity.INFO,
        summary=(
            "Powerful browser features (camera, microphone, geolocation, clipboard) "
            "remain available to embedded third-party frames because no "
            "Permissions-Policy narrows them."
        ),
        remediation=(
            "Send an explicit allowlist, e.g. `Permissions-Policy: camera=(), "
            "microphone=(), geolocation=(), browsing-topics=()`."
        ),
        cwe=("CWE-693",),
        tags=("headers", "privacy", "client-side"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        if snap.header("permissions-policy") or snap.header("feature-policy"):
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="No Permissions-Policy (or legacy Feature-Policy) header.",
            evidence=Evidence(response=snap.render_response(250)),
            slot="permissions-policy",
            confidence=Confidence.TENTATIVE,
        ))


@register
class IsolationHeadersCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-009",
        name="Cross-origin isolation headers absent (COOP / CORP / COEP)",
        severity=Severity.INFO,
        summary=(
            "`Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and "
            "`Cross-Origin-Embedder-Policy` are not set, so window references to "
            "cross-origin documents survive, cross-origin reads are unconstrained, "
            "and the page never becomes cross-origin isolated (XS-Leak surface)."
        ),
        remediation=(
            "Send `Cross-Origin-Opener-Policy: same-origin`, "
            "`Cross-Origin-Resource-Policy: same-origin` (or `same-site` where "
            "legitimate cross-origin embedding exists) and, once every embedded "
            "resource sends CORP, `Cross-Origin-Embedder-Policy: require-corp`."
        ),
        cwe=("CWE-346",),
        tags=("headers", "client-side", "privacy"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        missing = [
            h for h in (
                "cross-origin-opener-policy",
                "cross-origin-resource-policy",
                "cross-origin-embedder-policy",
            )
            if not snap.header(h)
        ]
        if not missing:
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary="Missing isolation header(s): " + ", ".join(missing) + ".",
            evidence=Evidence(
                response=snap.render_response(250),
                matched=tuple(missing),
            ),
            slot="coop-corp",
        ))


# --------------------------------------------------------------------------- #
# Deprecated / fingerprinting headers
# --------------------------------------------------------------------------- #


@register
class LegacyXssProtectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-010",
        name="Legacy X-XSS-Protection header present",
        severity=Severity.INFO,
        summary=(
            "`X-XSS-Protection` is deprecated. Values other than `0` enable the old "
            "auditor, which historically introduced XSS in its own right, and its "
            "presence signals an unfinished CSP migration."
        ),
        remediation=(
            "Send `X-XSS-Protection: 0` to disable the auditor outright and rely on "
            "Content-Security-Policy instead."
        ),
        cwe=("CWE-693",),
        tags=("headers", "xss"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        value = snap.header("x-xss-protection").strip()
        if not value or value.startswith("0"):
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary=f"Deprecated X-XSS-Protection in use: {value!r}.",
            evidence=Evidence(response=f"x-xss-protection: {value}", matched=(value,)),
            slot="xxssp",
        ))


@register
class ServerVersionHeaderCheck(ObservationCheck):
    """Split from the general disclosure check because the remediation is a
    one-line server config change, unlike a stack trace which indicates a real
    error-handling defect."""

    meta = CheckMeta(
        id="LH-HDR-011",
        name="Server banner discloses software version",
        severity=Severity.INFO,
        summary=(
            "The `Server` header names a product and version, letting an attacker "
            "skip fingerprinting and go straight to the matching exploit."
        ),
        remediation=(
            "Emit a bare product name (`server_tokens off;` in nginx, "
            "`ServerTokens Prod` in Apache) or strip the header at the edge."
        ),
        cwe=("CWE-200",),
        owasp=("A05:2021",),
        tags=("headers", "fingerprint"),
    )

    _VERSIONY = re.compile(r"\d+\.\d+")

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        server = snap.header("server")
        if not server or not self._VERSIONY.search(server):
            return []
        return _one(self.finding(
            url=ctx.origin,
            summary=f"Server header reveals a version: {server!r}.",
            evidence=Evidence(response=f"server: {server}", matched=(server,)),
            slot="server-version",
        ))


# --------------------------------------------------------------------------- #
# Legacy cross-domain policy
# --------------------------------------------------------------------------- #
@register
class PermittedCrossDomainCheck(ObservationCheck):
    """Part of the de-facto header set every scanner checks, and cheap to add.

    Only legacy clients (Flash, Acrobat, a few readers) honour
    /crossdomain.xml and /clientaccesspolicy.xml, but a permissive policy there
    lets those clients read cross-origin data that the same-origin policy would
    otherwise protect. Modern browsers ignore it, so this stays INFO.
    """

    meta = CheckMeta(
        id="LH-HDR-012",
        name="Missing or permissive X-Permitted-Cross-Domain-Policies",
        severity=Severity.INFO,
        summary=(
            "The response neither sends X-Permitted-Cross-Domain-Policies: none nor "
            "is guaranteed to have no policy file. A permissive /crossdomain.xml is "
            "a same-origin bypass for the legacy clients that still read it."
        ),
        remediation=(
            "Send X-Permitted-Cross-Domain-Policies: none on every response, and "
            "return 404 for /crossdomain.xml and /clientaccesspolicy.xml."
        ),
        cwe=("CWE-942", "CWE-16"),
        tags=("headers", "client-side", "legacy"),
    )

    #: values that grant more than the header's safest setting
    _PERMISSIVE = frozenset({"all", "*", "by-content-type", "by-ftp-filename"})

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        value = snap.header("x-permitted-cross-domain-policies").strip().lower()
        if value and value not in self._PERMISSIVE:
            return []
        if value:
            summary = f"X-Permitted-Cross-Domain-Policies is permissive ({value!r})."
            matched = (f"x-permitted-cross-domain-policies: {value}",)
        else:
            summary = "No X-Permitted-Cross-Domain-Policies header."
            matched = ()
        return _one(self.finding(
            url=ctx.origin,
            summary=summary,
            evidence=Evidence(response=snap.render_response(300), matched=matched),
            slot="permitted-cross-domain",
            confidence=Confidence.TENTATIVE,
        ))
