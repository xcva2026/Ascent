"""Cookie prefix contracts: __Host- and __Secure-.

RFC 6265bis gives two name prefixes a browser enforces at cookie-set time:

__Secure-
    the cookie must carry Secure.
__Host-
    Secure, no Domain attribute, and Path=/.

A site that uses the prefix but breaks the contract gets one of two behaviours,
both bad: modern browsers silently drop the cookie (the session quietly falls
apart), or - on a stack that tolerates it - the name still reads as "protected"
to every reviewer downstream. Splitting the two cases matters because the fix is
different: the first needs the attribute, the second needs the attribute plus a
scope change.

Zero requests: this is a pure reading of Set-Cookie.
"""

from __future__ import annotations

from lowhunt.checks.base import CheckMeta, ObservationCheck, register
from lowhunt.checks.cookies import _cookie_evidence, iter_cookies
from lowhunt.models import Confidence, Finding, Observation, Severity


@register
class CookiePrefixCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-005",
        name="Cookie prefix contract violated",
        severity=Severity.LOW,
        summary=(
            "A cookie uses the __Host- or __Secure- prefix but does not satisfy the "
            "attributes that prefix promises. Browsers either drop such a cookie "
            "outright (a session that silently stops working) or, on laxer stacks, "
            "keep a cookie whose name implies protections it does not have."
        ),
        remediation=(
            "__Secure- cookies need Secure. __Host- cookies need Secure, Path=/, and "
            "no Domain attribute - if the cookie must be shared across subdomains, "
            "drop the __Host- prefix instead of weakening it."
        ),
        cwe=("CWE-614", "CWE-1275"),
        owasp=("A05:2021", "A07:2021"),
        tags=("cookies", "session"),
        cost=0,
    )

    async def run(self, ctx, subject: Observation):
        findings: list[Finding] = []
        for cookie in iter_cookies(subject.snapshot):
            name = cookie.name
            lower = name.lower()
            problems: list[str] = []
            if lower.startswith("__host-"):
                if not cookie.has("secure"):
                    problems.append("__Host- cookie without Secure")
                if cookie.has("domain"):
                    problems.append("__Host- cookie must not set Domain")
                if cookie.get("path") != "/":
                    problems.append("__Host- cookie must set Path=/")
            elif lower.startswith("__secure-"):
                if not cookie.has("secure"):
                    problems.append("__Secure- cookie without Secure")
            else:
                continue
            if not problems:
                continue
            note = "; ".join(problems)
            findings.append(
                self.finding(
                    slot=name,
                    title="Cookie prefix contract violated: " + name,
                    url=subject.url,
                    summary=(
                        name + " claims a browser-enforced prefix but breaks it (" + note
                        + "). Browsers drop such cookies, and reviewers read the name "
                        "as a guarantee it does not provide."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=_cookie_evidence(subject.snapshot, cookie, note),
                    cookie=name,
                    problems=problems,
                )
            )
        return findings


__all__ = ["CookiePrefixCheck"]
