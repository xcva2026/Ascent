"""Server-side depth: deployment, login and diagnostic defects.

These checks cover gaps that sit between the header rules and the injection
rules: an exposed directory index, a login endpoint that never throttles, a login
that answers differently for a real and a made-up user, a CSP nonce reused across
pages, a debug switch that turns on diagnostics, and a password field that lets
the browser remember it.

The two login checks are bounded by ``ctx.claim`` and only run when the page
actually presents a POST login form; they never guess endpoints.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin, urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import excerpt_around

_DIRECTORY_TITLE = re.compile(r"<title>\s*(?:Index of /|Directory listing for|Directory Index)",
                              re.I)
_LINK = re.compile(r"<a\b[^>]*\bhref\s*=\s*[\"']([^\"']+)[\"']", re.I)
_NONCE = re.compile(r"\bnonce-([A-Za-z0-9+/=_-]{6,})", re.I)
_DIAGNOSTIC = re.compile(
    r"Traceback \(most recent call last\)|Stack trace|SQLSTATE|SELECT \* FROM|"
    r"Exception in thread|DEBUG\s+[A-Z_]+=|phpinfo\(\)|at [a-z]+\.[a-z]+\.[A-Z][A-Za-z]+\(",
    re.I)
_THROTTLE = re.compile(r"too many|rate limit|throttl|locked|try again later|"
                       r"请求过于频繁|账户锁定|操作过于频繁", re.I)
_AUTH_FAILURE = re.compile(r"invalid|bad credential|incorrect|unknown user|login failed|"
                           r"authentication fail|wrong password|认证失败|密码错误|用户名不存在", re.I)
_PASSWORD_INPUT = re.compile(r"<input\b[^>]*>", re.I | re.S)
_AUTOCOMPLETE = re.compile(r"\bautocomplete\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I)
_DEBUG_FLAGS = ("debug=1", "_debug=1", "debug=true")


def _login_form(subject: Observation) -> tuple[str, str, str, str] | None:
    """(action_url, method, user_field, password_field) for a POST login form."""
    for form in subject.forms or ():
        if (form.method or "").lower() != "post":
            continue
        user = ""
        password = ""
        for field in form.fields:
            if field.type == "password" or "pass" in field.name.lower():
                password = field.name or "password"
            elif field.type in ("text", "email", "") and not user:
                user = field.name or "username"
        if not password:
            continue
        return urljoin(subject.url, form.action or subject.url), form.method, user, password
    return None


def csp_nonces(headers) -> list[str]:
    """Nonce values declared in the page's Content-Security-Policy header(s)."""
    policies = headers.get_all("content-security-policy") if hasattr(headers, "get_all") else []
    if not policies:
        single = headers.get("content-security-policy", "")
        policies = [single] if single else []
    out: list[str] = []
    for policy in policies:
        out.extend(_NONCE.findall(policy or ""))
    return list(dict.fromkeys(out))


def autocomplete_issues(html: str) -> list[str]:
    """Password inputs that let the browser persist the credential."""
    out: list[str] = []
    for match in _PASSWORD_INPUT.finditer(html):
        tag = match.group(0)
        if not re.search(r"\btype\s*=\s*(?:\"password\"|'password'|password\b)", tag, re.I):
            continue
        found = _AUTOCOMPLETE.search(tag)
        value = next((group for group in found.groups() if group is not None), "") if found else ""
        lowered = value.strip().lower()
        if lowered in ("off", "new-password", "current-password"):
            continue
        out.append(" ".join(tag.split())[:160])
    return out


def _is_throttled(snap) -> bool:
    if snap is None:
        return False
    if snap.status == 429:
        return True
    if (snap.headers.get("retry-after") or "").strip():
        return True
    return bool(_THROTTLE.search(snap.text(1000)))


@register
class DirectoryListingCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-EXPO-001", name="Directory listing enabled", severity=Severity.MEDIUM,
        summary=("The server renders an index of files in a directory. Backups, dotfiles, "
                 "logs, upload directories and forgotten archives become directly readable "
                 "by name instead of needing to be guessed."),
        remediation=("Disable autoindexing (Options -Indexes in Apache, autoindex off in nginx) "
                     "and serve a fixed index document for every public directory."),
        cwe=("CWE-548",), owasp=("A05:2021",), tags=("files", "misconfig", "disclosure"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        html = subject.snapshot.text(60_000) if not subject.snapshot.error else ""
        if not _DIRECTORY_TITLE.search(html):
            return []
        links = [href for href in _LINK.findall(html)
                 if href not in ("../", "/") and not href.startswith("?")]
        if not links:
            return []
        return [self.finding(
            url=subject.url,
            summary="Directory listing exposes " + str(len(links)) + " entry/entries.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(),
                              matched=tuple(links[:10])),
            slot="directory-listing",
        )]


@register
class LoginNoRateLimitCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-ATH-001", name="Login endpoint has no rate limiting", severity=Severity.MEDIUM,
        summary=("Five consecutive failed logins produced identical responses with no 429, "
                 "Retry-After or lockout message. An attacker can try password sprays or "
                 "credential stuffing against this endpoint at full speed."),
        remediation=("Apply per-account and per-source throttling with exponential backoff, "
                     "return 429 plus Retry-After, and add MFA on privileged accounts."),
        cwe=("CWE-307",), owasp=("A07:2021",), tags=("auth", "brute", "rate-limit"), cost=5,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        form = _login_form(subject)
        if form is None or ctx.budget_left < 10 or not ctx.claim("auth.rate-limit", 1):
            return []
        url, _method, user_field, password_field = form
        username = str(ctx.config.auth.get("username") or "")
        user_field = str(ctx.config.auth.get("user_field") or user_field or "username")
        password_field = str(ctx.config.auth.get("password_field") or password_field)
        data = {user_field: username, password_field: ""}
        responses: list[tuple[int, str]] = []
        for index in range(5):
            payload = dict(data, **{password_field: "lh-wrong-" + str(index)})
            snap = await ctx.post(url, data=payload)
            if snap is None or snap.error:
                return []
            if _is_throttled(snap):
                return []
            responses.append((snap.status, snap.text(600)))
        if len(set(responses)) != 1:
            return []
        status, body = responses[0]
        # A 404/405 means the form's action is not a login handler; a 200 "ok"
        # means nothing is being checked at all. Neither is a rate-limit finding.
        if status in (404, 405):
            return []
        if status not in (401, 403) and not _AUTH_FAILURE.search(body):
            return []
        return [self.finding(
            url=url,
            summary="Five failed logins all returned " + str(status) + " with no throttling.",
            confidence=Confidence.FIRM,
            evidence=Evidence(
                request="POST " + url + " (" + user_field + "=" + (username or "(empty)") + ", "
                        + password_field + "=lh-wrong-0..4)",
                response=body[:300],
                note="5 identical responses, no 429 / Retry-After / lockout marker",
            ),
            slot="login-no-ratelimit",
        )]


@register
class UsernameEnumerationCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-ATH-002", name="Username enumeration through login response",
        severity=Severity.MEDIUM,
        summary=("A failed login for a known account and a failed login for a nonexistent "
                 "account return different responses. An attacker can confirm which usernames "
                 "exist before attempting passwords, then target only real accounts."),
        remediation=("Return the same status, body and timing for every failed login, regardless "
                     "of whether the account exists; send a generic message and log the "
                     "distinction server-side only."),
        cwe=("CWE-204",), owasp=("A07:2021",), tags=("auth", "enumeration"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        known = str(ctx.config.auth.get("username") or "")
        form = _login_form(subject)
        if not known or form is None or ctx.budget_left < 6 or not ctx.claim("auth.enumeration", 1):
            return []
        url, _method, user_field, password_field = form
        user_field = str(ctx.config.auth.get("user_field") or user_field or "username")
        password_field = str(ctx.config.auth.get("password_field") or password_field)
        ghost = "__lh_nonexistent_" + ctx.fresh_token()[:6] + "__"
        unknown_snap = await ctx.post(url, data={user_field: ghost,
                                                 password_field: "lh-wrong-pass"})
        known_snap = await ctx.post(url, data={user_field: known,
                                               password_field: "lh-wrong-pass"})
        if unknown_snap is None or known_snap is None:
            return []
        if unknown_snap.error or known_snap.error:
            return []
        if _is_throttled(unknown_snap) or _is_throttled(known_snap):
            return []
        if unknown_snap.status == known_snap.status and unknown_snap.text(600) == known_snap.text(600):
            return []
        if known_snap.headers.get("set-cookie") or unknown_snap.headers.get("set-cookie"):
            return []
        return [self.finding(
            url=url,
            summary=("Failed login differs between a real username (" + known
                     + ") and a nonexistent one."),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request="POST " + url + " with " + user_field + "=" + known + " vs " + ghost,
                response="known -> " + str(known_snap.status) + " "
                         + known_snap.text(160).replace("\n", " ")
                         + "\nunknown -> " + str(unknown_snap.status) + " "
                         + unknown_snap.text(160).replace("\n", " "),
                matched=("differential",),
            ),
            slot="user-enumeration",
        )]


@register
class CspNonceReuseCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-025", name="CSP nonce reused across responses",
        severity=Severity.MEDIUM,
        summary=("The same CSP script nonce appears in two different responses. A nonce is "
                 "only useful if it is unpredictable and fresh per response; a static or "
                 "reused nonce lets anyone who saw one page inject script that passes CSP on "
                 "another."),
        remediation=("Generate a cryptographically random nonce of at least 128 bits for "
                     "every HTTP response, and never cache a response containing a nonce."),
        cwe=("CWE-330",), owasp=("A03:2021",), tags=("csp", "headers", "crypto"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if subject.snapshot.error:
            return []
        nonces = csp_nonces(subject.headers)
        if not nonces:
            return []
        seen = ctx.scratch("csp.nonce.urls", lambda: {})
        findings: list[Finding] = []
        for nonce in nonces:
            first = seen.get(nonce)
            if first is None:
                seen[nonce] = subject.url
                continue
            if first == subject.url or not ctx.claim("hdr.nonce-report:" + nonce, 1):
                continue
            findings.append(self.finding(
                url=subject.url,
                summary="CSP nonce is also used on " + first + ".",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=subject.snapshot.request.render(),
                    matched=("nonce-" + nonce, first),
                    note="first seen on " + first,
                ),
                slot="csp-nonce-reuse:" + nonce,
            ))
        return findings


@register
class DebugParameterCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-019", name="Debug parameter enables diagnostics", severity=Severity.MEDIUM,
        summary=("Adding a common debug flag to a URL switches on verbose diagnostics that "
                 "are absent from the normal response: stack traces, SQL statements or "
                 "configuration dumps. The switch is reachable by anyone who reads the "
                 "parameter name."),
        remediation=("Remove debug switches from production builds and gate diagnostics "
                     "behind server-side authentication and environment configuration, "
                     "never a query parameter."),
        cwe=("CWE-489",), owasp=("A05:2021",), tags=("disclosure", "debug"), cost=3,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if (subject.snapshot.error or subject.status != 200 or not subject.snapshot.is_html
                or ctx.budget_left < 3 or not ctx.claim("inf.debug", 6)):
            return []
        baseline = subject.snapshot.text(20_000)
        parts = urlsplit(subject.url)
        joiner = "&" if parts.query else "?"
        for flag in _DEBUG_FLAGS:
            url = subject.url + joiner + flag
            snap = await ctx.get(url, cache=False)
            if snap is None or snap.error:
                continue
            body = snap.text(20_000)
            hit = _DIAGNOSTIC.search(body)
            if hit is None or hit.group(0).lower() in baseline.lower():
                continue
            return [self.finding(
                url=url,
                summary="Setting " + flag + " turned on diagnostic output.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=excerpt_around(body, hit.group(0), 120),
                    matched=(flag, hit.group(0)[:80]),
                ),
                slot="debug-param:" + flag,
            )]
        return []


@register
class AutocompleteCredentialCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-FRM-004", name="Password field allows browser autocomplete",
        severity=Severity.LOW,
        summary=("A password input does not disable autocomplete. On a shared or kiosk "
                 "browser the credential is stored and can be filled or read by the next "
                 "user without knowing it."),
        remediation=("Set autocomplete=\"off\" (or \"current-password\" where a password "
                     "manager is wanted with explicit user consent) and avoid shared-browser "
                     "sessions for privileged applications."),
        cwe=("CWE-525",), owasp=("A04:2021",), tags=("forms", "client-side"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        html = subject.snapshot.text(400_000) if not subject.snapshot.error else ""
        hits = autocomplete_issues(html)[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A password input has no autocomplete restriction.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(), matched=tuple(hits)),
            slot="autocomplete-password",
        )]
