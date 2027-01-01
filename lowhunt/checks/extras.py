"""Second wave of low/medium checks.

Each class here exists because a real triage conversation kept needing it: a
report-only CSP that looks like a policy, an X-Frame-Options value no browser has
honoured since 2015, a redirect that accepts a javascript: target, a password
page the CDN is allowed to cache. They are cheap (mostly zero requests) and each
one is narrow enough to keep a false positive rare.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity, Target
from lowhunt.utils import with_params

_JS_SCHEME = re.compile(r"^\s*javascript:", re.I)
_ABS_SCHEME = re.compile(r"^\s*(?:https?:)?//", re.I)
_STACK = re.compile(r"(Traceback \(most recent call last\)|java\.lang\.[A-Za-z]+Exception|"
                    r"at [\w.$]+\([\w.]+\.java:\d+\)|Stack trace)", re.I)


@register
class ReportOnlyCspCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-013", name="CSP is report-only", severity=Severity.LOW,
        summary=("A Content-Security-Policy-Report-Only header is present but no "
                 "enforcing policy is. Report-only blocks nothing; it only collects "
                 "violations."),
        remediation="Ship the policy as Content-Security-Policy once the reports are quiet.",
        cwe=("CWE-693",), owasp=("A05:2021",), tags=("headers", "csp"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        report_only = subject.snapshot.header("content-security-policy-report-only")
        enforcing = subject.snapshot.header("content-security-policy")
        if not report_only or enforcing:
            return []
        return [self.finding(
            url=subject.url,
            summary="Only the report-only CSP header is set; nothing is enforced.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Content-Security-Policy-Report-Only: " + report_only[:180]),
            slot="report-only", title="CSP is report-only",
        )]


@register
class InvalidFrameOptionsCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-014", name="X-Frame-Options uses an invalid value", severity=Severity.LOW,
        summary=("X-Frame-Options is set to ALLOW-FROM or ALLOWALL, which current "
                 "browsers ignore - the page is frameable while looking protected."),
        remediation="Use DENY or SAMEORIGIN, and add frame-ancestors to the CSP.",
        cwe=("CWE-1021",), owasp=("A05:2021",), tags=("headers", "clickjacking"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        value = subject.snapshot.header("x-frame-options").strip()
        if not value or value.upper() in ("DENY", "SAMEORIGIN"):
            return []
        upper = value.upper()
        if "ALLOW-FROM" not in upper and "ALLOWALL" not in upper:
            return []
        return [self.finding(
            url=subject.url,
            summary="X-Frame-Options is " + value + ", which browsers ignore.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="X-Frame-Options: " + value),
            slot="xfo", title="X-Frame-Options value ignored by browsers",
        )]


@register
class MissingCharsetCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-015", name="HTML without a declared charset", severity=Severity.INFO,
        summary=("An HTML response declares no charset in Content-Type and no meta tag. "
                 "Browsers then sniff, which enables UTF-7 style tricks and mojibake."),
        remediation="Send Content-Type: text/html; charset=utf-8.",
        cwe=("CWE-436",), owasp=("A05:2021",), tags=("headers", "encoding"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_html:
            return []
        ctype = subject.snapshot.header("content-type").lower()
        if "charset=" in ctype:
            return []
        if "charset=" in subject.text[:4096].lower():
            return []
        return [self.finding(
            url=subject.url,
            summary="HTML served without a charset declaration.",
            confidence=Confidence.FIRM,
            evidence=Evidence(response="Content-Type: " + (ctype or "(missing)")),
            slot="charset", title="HTML charset not declared",
        )]


@register
class PermissiveFeaturePolicyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-016", name="Permissions-Policy allows sensitive features everywhere",
        severity=Severity.LOW,
        summary=("Permissions-Policy grants camera, microphone or geolocation to every "
                 "origin ('*'). Any embedded frame can then ask the user for them."),
        remediation="Restrict sensitive features to 'self' or to the specific frame origin.",
        cwe=("CWE-693",), owasp=("A05:2021",), tags=("headers", "privacy"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        policy = subject.snapshot.header("permissions-policy")
        if not policy:
            return []
        bad = [part.strip() for part in policy.split(",")
               if re.search(r"(camera|microphone|geolocation)\s*=\s*\*", part)]
        if not bad:
            return []
        return [self.finding(
            url=subject.url,
            summary="Permissions-Policy opens " + ", ".join(bad[:2]) + " to all origins.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Permissions-Policy: " + policy[:200]),
            slot="permissions-policy", title="Permissions-Policy allows * for sensitive features",
        )]


@register
class NullOriginCorsCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-COR-003", name="CORS trusts the null origin", severity=Severity.MEDIUM,
        summary=("Access-Control-Allow-Origin reflects 'null' together with credentials. "
                 "Sandboxed iframes and data: URLs send Origin: null, so any page that "
                 "can host one can read authenticated responses."),
        remediation="Never allow null; match an explicit allow-list of origins.",
        cwe=("CWE-942",), owasp=("A05:2021",), tags=("cors", "session"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        allow = subject.snapshot.header("access-control-allow-origin").strip().lower()
        creds = subject.snapshot.header("access-control-allow-credentials").strip().lower()
        if allow != "null" or creds != "true":
            return []
        return [self.finding(
            url=subject.url,
            summary="ACAO is null and credentials are allowed.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Access-Control-Allow-Origin: null\n"
                                       "Access-Control-Allow-Credentials: true"),
            slot="null-origin", title="CORS allows Origin: null with credentials",
        )]


@register
class DangerousRedirectSchemeCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-RDR-003", name="Redirect accepts a javascript: or scheme-relative URL",
        severity=Severity.MEDIUM,
        summary=("A redirect parameter echoes a javascript: payload or a "
                 "protocol-relative //host target into Location. The first is script "
                 "execution in the origin, the second is an off-site redirect that "
                 "bypasses naive checks."),
        remediation="Allow only http(s) with an explicit host allow-list; reject other schemes.",
        cwe=("CWE-601", "CWE-79"), owasp=("A01:2021",), tags=("redirect", "injection"), cost=4,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = [name for name, _ in parse_qsl(urlsplit(subject.url).query, keep_blank_values=True)]
        for name in names[:2]:
            for payload, label in (("javascript:alert(1)", "javascript:"),
                                   ("//evil.example/", "protocol-relative")):
                snap = await ctx.get(with_params(subject.url, {name: payload}), cache=False)
                if snap is None or snap.error:
                    continue
                location = snap.header("location")
                if not location:
                    continue
                if label == "javascript:" and not _JS_SCHEME.search(location):
                    continue
                if label == "protocol-relative" and not _ABS_SCHEME.search(location):
                    continue
                return [self.finding(
                    url=subject.url,
                    summary="Parameter " + name + " put " + label + " into Location.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(request=snap.request.render(),
                                      response="Location: " + location[:160],
                                      matched=(payload,)),
                    slot="redirect-scheme:" + name, title="Dangerous redirect scheme in " + name,
                )]
        return []


@register
class StackTraceInApiCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-012", name="Stack trace in a JSON or XML response", severity=Severity.LOW,
        summary=("A non-HTML response contains a language stack trace. API errors that "
                 "leak frames disclose file paths, library versions and internal calls."),
        remediation="Return a generic error body and log the trace server-side with a request id.",
        cwe=("CWE-209",), owasp=("A05:2021",), tags=("disclosure", "error-handling"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if subject.snapshot.is_html or not subject.snapshot.is_text:
            return []
        body = subject.text[:100_000]
        match = _STACK.search(body)
        if not match:
            return []
        return [self.finding(
            url=subject.url,
            summary="A stack trace was returned in a machine-readable response.",
            confidence=Confidence.FIRM,
            evidence=Evidence(response=body[max(0, match.start() - 40):match.end() + 120]),
            slot="stack-api", title="Stack trace disclosed in API response",
        )]


@register
class FrameworkVersionHeaderCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-013", name="Framework version exposed in a header", severity=Severity.INFO,
        summary=("X-AspNet-Version, X-AspNetMvc-Version or X-Generator reveals the exact "
                 "framework build, which narrows the exploit search."),
        remediation="Remove the version headers in the server or framework configuration.",
        cwe=("CWE-200",), owasp=("A05:2021",), tags=("disclosure", "headers"), cost=0,
    )

    HEADERS = ("x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache")

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = [(name, subject.snapshot.header(name)) for name in self.HEADERS]
        hits = [(name, value) for name, value in hits if value]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="Version header(s): " + ", ".join(name for name, _ in hits),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="\n".join(name + ": " + value for name, value in hits)),
            slot="version-header", title="Framework version exposed in headers",
        )]


@register
class PasswordPageCacheableCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CAC-004", name="Page with a password field may be cached", severity=Severity.LOW,
        summary=("A response containing a password input carries no Cache-Control: no-store. "
                 "Shared caches and the back button can then retain a filled-in form."),
        remediation="Send Cache-Control: no-store on any page that renders a password field.",
        cwe=("CWE-525",), owasp=("A04:2021",), tags=("cache", "session"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        has_password = any(
            any((field.type or "").lower() == "password" for field in form.fields)
            for form in subject.forms
        )
        if not has_password:
            return []
        cache = subject.snapshot.header("cache-control").lower()
        if "no-store" in cache:
            return []
        return [self.finding(
            url=subject.url,
            summary="Password form rendered without Cache-Control: no-store.",
            confidence=Confidence.FIRM,
            evidence=Evidence(response="Cache-Control: " + (cache or "(missing)")),
            slot="password-cache", title="Password page is cacheable",
        )]


@register
class GraphQLOverGetCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-GQL-002", name="GraphQL accepts GET queries", severity=Severity.MEDIUM,
        summary=("The GraphQL endpoint answers a query supplied in the URL. GET queries "
                 "land in logs, proxies and browser history, and can be triggered "
                 "cross-site with an image tag."),
        remediation="Accept POST with application/json only, and reject query in the URL.",
        cwe=("CWE-200", "CWE-352"), owasp=("A03:2021",), tags=("graphql", "api"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = subject.root + "graphql?query=%7B__typename%7D"
        snap = await ctx.get(url, cache=False)
        if snap is None or snap.error or not snap.is_text:
            return []
        body = snap.text(20_000)
        if '"data"' not in body or "__typename" not in body:
            return []
        return [self.finding(
            url=url,
            summary="GET /graphql?query=... returned data, so queries are accepted in the URL.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=body[:300],
                              matched=("__typename",)),
            slot="gql-get", title="GraphQL over GET accepted",
        )]


@register
class EvalInInlineScriptCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-JSC-001", name="eval or document.write in inline script", severity=Severity.INFO,
        summary=("Inline script uses eval or document.write. Both turn any earlier string "
                 "concatenation bug into script execution and force unsafe-eval in CSP."),
        remediation=("Replace eval with JSON.parse or a lookup table; build nodes "
                     "instead of document.write."),
        cwe=("CWE-95", "CWE-79"), owasp=("A03:2021",), tags=("javascript", "client-side"), cost=0,
    )

    PATTERN = re.compile(r"\b(eval\s*\(|document\.write\s*\()")

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        for script in subject.inline_js:
            match = self.PATTERN.search(script)
            if not match:
                continue
            return [self.finding(
                url=subject.url,
                summary="Inline script calls " + match.group(1).rstrip("( ") + ".",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(matched=(script[max(0, match.start() - 30):match.end() + 30],)),
                slot="eval-inline", title="eval/document.write in inline script",
            )]
        return []


@register
class FormPostsToPlaintextCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-MIX-002", name="Form on an HTTPS page posts to plaintext HTTP",
        severity=Severity.LOW,
        summary=("An HTTPS page contains a form whose action is http://. Browsers warn "
                 "and may block; whatever is typed is transmitted in clear."),
        remediation="Point every form at https:// and add HSTS with includeSubDomains.",
        cwe=("CWE-319",), owasp=("A02:2021",), tags=("mixed-content", "transport"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.url.lower().startswith("https://"):
            return []
        for form in subject.forms:
            if (form.action or "").lower().startswith("http://"):
                return [self.finding(
                    url=subject.url,
                    summary="Form action is " + form.action[:120] + " on an HTTPS page.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(matched=(form.action[:160],)),
                    slot="form-http", title="Form posts to plaintext HTTP",
                )]
        return []
