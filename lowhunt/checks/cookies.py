"""Cookie attribute hygiene.

Multiple ``Set-Cookie`` headers arrive as separate header lines, so this module
parses them individually instead of using ``headers.get`` (which would silently
drop all but the last). Each cookie name becomes its own fingerprint slot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Iterator

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity


@dataclass(slots=True)
class ParsedCookie:
    name: str
    value: str
    attributes: dict[str, str]

    @property
    def raw(self) -> str:
        bits = [f"{self.name}={self.value}"]
        for key, val in self.attributes.items():
            bits.append(key if val == "" else f"{key}={val}")
        return "; ".join(bits)

    def has(self, attr: str) -> bool:
        return attr.lower() in self.attributes

    def get(self, attr: str) -> str:
        return self.attributes.get(attr.lower(), "")


def parse_set_cookie(header_value: str) -> ParsedCookie | None:
    parts = [p.strip() for p in header_value.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    name = name.strip()
    if not name:
        return None
    attrs: dict[str, str] = {}
    for piece in parts[1:]:
        if not piece:
            continue
        key, sep, val = piece.partition("=")
        attrs[key.strip().lower()] = val.strip() if sep else ""
    return ParsedCookie(name=name, value=value.strip(), attributes=attrs)


_SESSIONISH = re.compile(r"(sess|sid|auth|token|jwt|login|user|remember|csrf|xsrf|account)", re.I)
_CONTAINERISH = re.compile(r"(cart|basket|theme|lang|locale|consent|pref|track|analytics)", re.I)


def iter_cookies(snapshot) -> Iterator[ParsedCookie]:
    seen: set[str] = set()
    for raw in snapshot.headers_multi("set-cookie"):
        parsed = parse_set_cookie(raw)
        if parsed is None or parsed.name in seen:
            continue
        seen.add(parsed.name)
        yield parsed


def _cookie_evidence(snapshot, cookie: ParsedCookie, note: str = "") -> Evidence:
    return Evidence(
        request=snapshot.request.render(),
        response=f"Set-Cookie: {cookie.raw}",
        matched=(cookie.raw,),
        note=note,
    )


# --------------------------------------------------------------------------- #


@register
class CookieMissingSecureCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-001",
        name="Cookie without Secure flag",
        severity=Severity.LOW,
        summary=(
            "A cookie is set without `Secure`, so the browser also sends it over "
            "plaintext HTTP. Any downgrade - one mixed-content request is enough to "
            "invite one - exposes it to a passive network attacker."
        ),
        remediation="Append `; Secure` to every `Set-Cookie` on an HTTPS origin.",
        cwe=("CWE-614", "CWE-319"),
        owasp=("A02:2021", "A07:2021"),
        tags=("cookies", "transport"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if ctx.target.scheme != "https" or snap.error:
            return []
        out: list[Finding] = []
        for cookie in iter_cookies(snap):
            if cookie.has("secure") or cookie.name.lower().startswith("__secure-"):
                continue
            out.append(self.finding(
                url=ctx.origin,
                summary=f"Cookie `{cookie.name}` is set without the Secure attribute.",
                evidence=_cookie_evidence(snap, cookie),
                slot=f"cookie-secure:{cookie.name}",
                title=f"Cookie `{cookie.name}` missing Secure",
            ))
        return out


@register
class CookieMissingHttpOnlyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-002",
        name="Session cookie without HttpOnly",
        severity=Severity.LOW,
        summary=(
            "A cookie whose name suggests a session token is readable from "
            "JavaScript. One XSS anywhere on the origin then converts into durable "
            "session theft instead of a single-page defacement."
        ),
        remediation=(
            "Set `HttpOnly` on every cookie the front end does not need to read. If "
            "the SPA genuinely requires the token, switch to an HttpOnly refresh "
            "cookie plus short-lived in-memory access tokens."
        ),
        cwe=("CWE-1004", "CWE-79"),
        owasp=("A07:2021",),
        tags=("cookies", "xss"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []
        out: list[Finding] = []
        for cookie in iter_cookies(snap):
            if cookie.has("httponly"):
                continue
            if not _SESSIONISH.search(cookie.name) or _CONTAINERISH.search(cookie.name):
                continue
            out.append(self.finding(
                url=ctx.origin,
                summary=f"Session-like cookie `{cookie.name}` is script-readable (no HttpOnly).",
                evidence=_cookie_evidence(
                    snap, cookie,
                    note="Flagged because the cookie name matches a session pattern; "
                         "confirm it actually carries an authenticator before filing.",
                ),
                slot=f"cookie-httponly:{cookie.name}",
                title=f"Cookie `{cookie.name}` missing HttpOnly",
                confidence=Confidence.TENTATIVE,
            ))
        return out


@register
class CookieSameSiteCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-003",
        name="Cookie without SameSite / invalid None",
        severity=Severity.LOW,
        summary=(
            "A cookie has no `SameSite` attribute, or uses `SameSite=None` without "
            "`Secure`. Absent SameSite means the cookie rides along on cross-site "
            "requests - exactly the transport a CSRF attack needs. `None` without "
            "`Secure` is rejected by current browsers, so the cookie silently fails "
            "to persist."
        ),
        remediation=(
            "Send `SameSite=Lax` for ordinary cookies and `SameSite=Strict` for "
            "state-changing flows. Use `None; Secure` only for deliberate "
            "third-party embedding."
        ),
        cwe=("CWE-1275", "CWE-352"),
        owasp=("A01:2021",),
        tags=("cookies", "csrf"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []
        out: list[Finding] = []
        for cookie in iter_cookies(snap):
            same_site = cookie.get("samesite").lower()
            if same_site == "none" and not cookie.has("secure"):
                out.append(self.finding(
                    url=ctx.origin,
                    summary=(
                        f"Cookie `{cookie.name}` sets SameSite=None without Secure; "
                        "current browsers drop it."
                    ),
                    evidence=_cookie_evidence(snap, cookie),
                    slot=f"cookie-samesite-none:{cookie.name}",
                    title=f"Cookie `{cookie.name}` SameSite=None without Secure",
                    confidence=Confidence.CONFIRMED,
                ))
                continue
            if same_site:
                continue
            # Browsers now treat a missing SameSite as Lax, so an absent attribute
            # only matters when the cookie looks like an authenticator. Reporting a
            # theme or locale cookie at the same severity is how a report gets muted.
            sessionish = bool(_SESSIONISH.search(cookie.name)) and not _CONTAINERISH.search(
                cookie.name
            )
            out.append(self.finding(
                url=ctx.origin,
                summary=(
                    f"Session-like cookie `{cookie.name}` sets no SameSite and relies "
                    "on the browser's Lax default."
                    if sessionish
                    else f"Cookie `{cookie.name}` has no SameSite attribute."
                ),
                severity=Severity.LOW if sessionish else Severity.INFO,
                confidence=Confidence.FIRM if sessionish else Confidence.TENTATIVE,
                evidence=_cookie_evidence(snap, cookie),
                slot=f"cookie-samesite:{cookie.name}",
                title=f"Cookie `{cookie.name}` missing SameSite",
            ))
        return out


@register
class CookieScopeCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CKI-004",
        name="Cookie scope wider than the target",
        severity=Severity.MEDIUM,
        summary=(
            "A cookie is scoped to a parent domain that also hosts other "
            "applications, or violates the `__Host-`/`__Secure-` prefix contract. "
            "Every sibling sub-domain - including takeover-prone marketing and "
            "staging hosts - can then set or overwrite it (cookie tossing / session "
            "fixation)."
        ),
        remediation=(
            "Omit `Domain` so the cookie is host-only, or scope it to the narrowest "
            "sub-domain. Use `__Host-` prefixed names (host-only, Secure, Path=/) for "
            "authenticators."
        ),
        cwe=("CWE-1275", "CWE-565"),
        owasp=("A01:2021",),
        tags=("cookies",),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []
        out: list[Finding] = []
        for cookie in iter_cookies(snap):
            domain = cookie.get("domain").lstrip(".").lower()
            problems: list[str] = []
            if domain and domain != ctx.target.host and ctx.target.host.endswith("." + domain):
                problems.append(f"Domain={domain} covers sibling sub-domains of {ctx.target.host}")
            if domain and "." not in domain:
                problems.append(f"Domain={domain} is a top-level domain")
            name = cookie.name
            if name.startswith("__Host-"):
                if cookie.has("domain") or not cookie.has("secure") or cookie.get("path") != "/":
                    problems.append("__Host- prefix requires no Domain, Secure and Path=/")
            elif name.startswith("__Secure-") and not cookie.has("secure"):
                problems.append("__Secure- prefix requires the Secure attribute")
            if not problems:
                continue
            out.append(self.finding(
                url=ctx.origin,
                summary=f"Cookie `{name}` scope problem: " + "; ".join(problems) + ".",
                evidence=_cookie_evidence(snap, cookie),
                slot=f"cookie-scope:{name}",
                title=f"Cookie `{name}` has an over-broad scope",
                detail="\n".join(f"- {p}" for p in problems),
            ))
        return out






