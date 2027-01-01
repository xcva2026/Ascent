"""Third wave, part A: header/cookie/cache/method details.

These are the findings a reviewer keeps writing by hand: a Referrer-Policy value
no browser recognises, two CSP headers fighting each other, a session cookie that
outlives its purpose, a Set-Cookie on a publicly cacheable response.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckMeta, ObservationCheck, register
from lowhunt.checks.cookies import iter_cookies
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_REFERRER_OK = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url",
}
_SESSIONISH = re.compile(r"(sess|sid|auth|token|jwt|login|user|remember|csrf|xsrf)", re.I)
_CSRFISH = re.compile(r"(csrf|xsrf|_token|authenticity)", re.I)


@register
class InvalidReferrerPolicyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-017", name="Referrer-Policy value not recognised", severity=Severity.LOW,
        summary=("The Referrer-Policy value is not one of the tokens browsers implement, "
                 "so they fall back to the default and the header is decorative."),
        remediation="Use strict-origin-when-cross-origin, or no-referrer.",
        cwe=("CWE-116",), owasp=("A05:2021",), tags=("headers", "privacy"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        value = subject.snapshot.header("referrer-policy").strip().lower()
        if not value:
            return []
        effective = value.split(",")[-1].strip()
        if effective in _REFERRER_OK:
            return []
        return [self.finding(
            url=subject.url,
            summary="Referrer-Policy is " + effective + ", which no browser implements.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Referrer-Policy: " + value),
            slot="referrer-token", title="Unknown Referrer-Policy value",
        )]


@register
class MultipleCspCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-018", name="Multiple Content-Security-Policy headers", severity=Severity.LOW,
        summary=("Two or more CSP headers are sent. Browsers intersect them, so the "
                 "effective policy is stricter than either one and nobody can predict "
                 "which directive is really in force."),
        remediation="Emit exactly one policy, built in one place.",
        cwe=("CWE-693",), owasp=("A05:2021",), tags=("headers", "csp"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        values = subject.snapshot.headers_multi("content-security-policy")
        if len(values) < 2:
            return []
        return [self.finding(
            url=subject.url,
            summary=str(len(values)) + " Content-Security-Policy headers are sent.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="\n".join(values)[:400]),
            slot="multi-csp", title="Multiple CSP headers",
        )]


@register
class CspDataSchemeCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-019", name="CSP allows data: in script-src", severity=Severity.LOW,
        summary=("script-src permits data:, so an injected data: URL executes as script. "
                 "It also makes the policy much easier to bypass with reflected input."),
        remediation="Remove data: from script-src; serve scripts from known paths with a nonce.",
        cwe=("CWE-693",), owasp=("A05:2021",), tags=("headers", "csp"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        policy = subject.snapshot.header("content-security-policy").lower()
        if not policy:
            return []
        for directive in policy.split(";"):
            if not directive.strip().startswith("script-src"):
                continue
            if "data:" in directive:
                return [self.finding(
                    url=subject.url,
                    summary="script-src contains data:.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(response="CSP: " + directive.strip()[:160]),
                    slot="csp-data", title="CSP script-src allows data:",
                )]
        return []


@register
class MalformedPermissionsPolicyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-020", name="Permissions-Policy syntax is malformed", severity=Severity.INFO,
        summary=("A Permissions-Policy directive has no value list (no '=()' or '=*'), so "
                 "the browser drops that directive entirely."),
        remediation="Write features as feature=(self) or feature=* explicitly.",
        cwe=("CWE-693",), owasp=("A05:2021",), tags=("headers", "privacy"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        policy = subject.snapshot.header("permissions-policy")
        if not policy:
            return []
        tokens = [token for token in re.split(r"[,\s]+", policy) if token]
        broken = [token for token in tokens if "=" not in token and not token.startswith("(")]
        if not broken:
            return []
        return [self.finding(
            url=subject.url,
            summary="Directive(s) without a value: " + ", ".join(broken[:3]),
            confidence=Confidence.FIRM,
            evidence=Evidence(response="Permissions-Policy: " + policy[:200]),
            slot="pp-syntax", title="Malformed Permissions-Policy",
        )]


@register
class CharsetMismatchCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-021", name="Charset in header and meta disagree", severity=Severity.INFO,
        summary=("Content-Type declares one charset and the document declares another. "
                 "Browsers use the header; other consumers may use the meta tag, which "
                 "produces mojibake or filter bypasses."),
        remediation="Declare UTF-8 in both places, or only in the header.",
        cwe=("CWE-436",), owasp=("A05:2021",), tags=("headers", "encoding"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_html:
            return []
        header = subject.snapshot.header("content-type").lower()
        match_header = re.search(r"charset=([\w-]+)", header)
        match_meta = re.search(r"<meta[^>]+charset=[\"']?([\w-]+)", subject.text[:4096].lower())
        if not match_header or not match_meta:
            return []
        if match_header.group(1) == match_meta.group(1):
            return []
        return [self.finding(
            url=subject.url,
            summary="Header says " + match_header.group(1) + ", meta says " + match_meta.group(1) + ".",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                response="Content-Type: " + header + "\nmeta charset: " + match_meta.group(1)),
            slot="charset-mismatch", title="Charset mismatch between header and meta",
        )]


@register
class LongLivedSessionCookieCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-006", name="Session cookie lives longer than a year", severity=Severity.LOW,
        summary=("A session-like cookie carries Max-Age above one year. A stolen session "
                 "stays usable long after the user thinks it expired."),
        remediation="Keep session cookies short (hours), rotate on privilege change, and store "
                    "long-lived secrets behind a refresh token.",
        cwe=("CWE-613",), owasp=("A07:2021",), tags=("cookies", "session"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for cookie in iter_cookies(subject.snapshot):
            if not _SESSIONISH.search(cookie.name):
                continue
            raw = cookie.get("max-age")
            try:
                seconds = int(raw)
            except (TypeError, ValueError):
                continue
            if seconds <= 31_536_000:
                continue
            return [self.finding(
                url=subject.url,
                summary=cookie.name + " has Max-Age " + str(seconds) + " seconds.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(response="Set-Cookie: " + cookie.raw),
                slot="long-session:" + cookie.name, title="Session cookie outlives a year",
            )]
        return []


@register
class CookieWithoutPathCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-007", name="Cookie set without an explicit Path", severity=Severity.INFO,
        summary=("A Set-Cookie without Path defaults to the request directory, which can be "
                 "broader or narrower than intended and changes as routes move."),
        remediation="Always set Path=/ (or the narrowest prefix) explicitly.",
        cwe=("CWE-16",), owasp=("A05:2021",), tags=("cookies",), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        missing = [cookie.name for cookie in iter_cookies(subject.snapshot) if not cookie.has("path")]
        if not missing:
            return []
        return [self.finding(
            url=subject.url,
            summary="Cookie(s) without Path: " + ", ".join(missing[:4]),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(matched=tuple(missing[:4])),
            slot="cookie-path", title="Cookie without Path attribute",
        )]


@register
class CsrfCookieWithoutSameSiteCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-008", name="CSRF cookie without SameSite", severity=Severity.LOW,
        summary=("A cookie whose name marks it as a CSRF token has no SameSite attribute. "
                 "Double-submit protection then depends on the attacker not being able to "
                 "send the cookie cross-site."),
        remediation="Set SameSite=Lax (or Strict) on CSRF cookies.",
        cwe=("CWE-1275",), owasp=("A01:2021",), tags=("cookies", "csrf"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for cookie in iter_cookies(subject.snapshot):
            if not _CSRFISH.search(cookie.name) or cookie.has("samesite"):
                continue
            return [self.finding(
                url=subject.url,
                summary=cookie.name + " has no SameSite attribute.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(response="Set-Cookie: " + cookie.raw),
                slot="csrf-cookie:" + cookie.name, title="CSRF cookie without SameSite",
            )]
        return []


@register
class PublicCachedSetCookieCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CAC-005", name="Set-Cookie on a publicly cacheable response", severity=Severity.MEDIUM,
        summary=("A response carries Set-Cookie while Cache-Control allows shared caches. "
                 "A CDN or proxy can store the header and hand one user's session to another."),
        remediation="Send Cache-Control: private, no-store on any response that sets cookies.",
        cwe=("CWE-524",), owasp=("A04:2021",), tags=("cache", "cookies", "session"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.headers_multi("set-cookie"):
            return []
        cache = subject.snapshot.header("cache-control").lower()
        if "no-store" in cache or "private" in cache:
            return []
        if "public" not in cache and "max-age" not in cache:
            return []
        return [self.finding(
            url=subject.url,
            summary="Set-Cookie with Cache-Control: " + (cache or "(none)"),
            confidence=Confidence.FIRM,
            evidence=Evidence(response="Cache-Control: " + (cache or "(none)") + "\n"
                                       + "Set-Cookie: " + subject.snapshot.header("set-cookie")[:120]),
            slot="cache-cookie", title="Session cookie on cacheable response",
        )]


@register
class CacheAgeConflictCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CAC-006", name="Expires in the past with max-age present", severity=Severity.INFO,
        summary=("Expires is already past while Cache-Control sets max-age. Caches resolve "
                 "the conflict differently; the response lifetime is unpredictable."),
        remediation="Send Cache-Control only, or keep Expires consistent with max-age.",
        cwe=("CWE-16",), owasp=("A04:2021",), tags=("cache",), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        cache = subject.snapshot.header("cache-control").lower()
        expires = subject.snapshot.header("expires")
        if "max-age" not in cache or not expires:
            return []
        if "1970" not in expires and "1999" not in expires and "2000" not in expires:
            low = expires.lower()
            if "thu, 01 jan 1970" not in low and "past" not in low:
                return []
        return [self.finding(
            url=subject.url,
            summary="Expires (" + expires + ") contradicts max-age.",
            confidence=Confidence.FIRM,
            evidence=Evidence(response="Expires: " + expires + "\nCache-Control: " + cache),
            slot="cache-conflict", title="Contradictory cache headers",
        )]


@register
class ConnectMethodCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-MTD-003", name="Allow header advertises CONNECT", severity=Severity.INFO,
        summary=("The Allow header lists CONNECT. An origin server has no use for it, and "
                 "advertising it invites proxy-style probing."),
        remediation="Serve only the methods the route implements (GET/HEAD/POST).",
        cwe=("CWE-16",), owasp=("A05:2021",), tags=("methods",), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        allow = subject.snapshot.header("allow")
        if "CONNECT" not in allow.upper():
            return []
        return [self.finding(
            url=subject.url,
            summary="Allow: " + allow[:120],
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Allow: " + allow),
            slot="connect", title="CONNECT advertised in Allow",
        )]
