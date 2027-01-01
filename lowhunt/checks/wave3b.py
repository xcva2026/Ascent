"""Third wave, part B: exposure, API behaviour and certificate lifetime.

The theme is "signals a reviewer acts on": a Symfony profiler token in a header,
a JSONP callback that reflects, a certificate that expires this week, a token
parked in localStorage where any XSS can read it.
"""

from __future__ import annotations

import datetime as dt
import re
import ssl
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity, Target

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_TOKENISH = re.compile(r"(csrf|xsrf|token|authenticity)", re.I)


@register
class WildcardCorsWithCredentialsCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-COR-004", name="ACAO wildcard combined with credentials", severity=Severity.MEDIUM,
        summary=("Access-Control-Allow-Origin is * and credentials are allowed. Browsers "
                 "reject that combination, which means the API's intent is unclear and one "
                 "proxy that rewrites the header turns it into a data leak."),
        remediation="Echo a specific allow-listed origin; never combine * with credentials.",
        cwe=("CWE-942",), owasp=("A05:2021",), tags=("cors",), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        allow = subject.snapshot.header("access-control-allow-origin").strip()
        creds = subject.snapshot.header("access-control-allow-credentials").strip().lower()
        if allow != "*" or creds != "true":
            return []
        return [self.finding(
            url=subject.url,
            summary="ACAO is * with Allow-Credentials: true.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Access-Control-Allow-Origin: *\n"
                                       "Access-Control-Allow-Credentials: true"),
            slot="cors-wildcard-cred", title="Wildcard CORS with credentials",
        )]


@register
class SchemeMismatchCorsCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-COR-005", name="CORS allows a plaintext origin", severity=Severity.LOW,
        summary=("An HTTPS page allows an http:// origin in Access-Control-Allow-Origin. "
                 "Any network attacker can take over the plaintext origin and read the "
                 "response."),
        remediation="Only allow https origins; reject http entirely.",
        cwe=("CWE-319",), owasp=("A05:2021",), tags=("cors", "transport"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        allow = subject.snapshot.header("access-control-allow-origin")
        if not subject.url.lower().startswith("https://") or not allow.lower().startswith("http://"):
            return []
        return [self.finding(
            url=subject.url,
            summary="HTTPS page allows plaintext origin " + allow[:100],
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Access-Control-Allow-Origin: " + allow),
            slot="cors-http-origin", title="CORS allows an http origin",
        )]


@register
class DataUriRedirectCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-RDR-004", name="Redirect accepts a data: URI", severity=Severity.MEDIUM,
        summary=("A redirect parameter echoes a data: URI into Location. Browsers refuse "
                 "to navigate there, but older ones render it, and the same validation gap "
                 "usually accepts javascript: as well."),
        remediation="Allow http(s) only, validated against a host allow-list.",
        cwe=("CWE-601",), owasp=("A01:2021",), tags=("redirect", "injection"), cost=3,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        names = [n for n, _ in _query_pairs(subject.url)][:2]
        for name in names:
            snap = await ctx.get(_with_param(subject.url, name, "data:text/html,<script>1</script>"),
                                 cache=False)
            if snap is None or snap.error:
                continue
            location = snap.header("location")
            if location.lower().startswith("data:"):
                return [self.finding(
                    url=subject.url,
                    summary="Parameter " + name + " put a data: URI into Location.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(request=snap.request.render(),
                                      response="Location: " + location[:160]),
                    slot="redirect-data:" + name, title="data: URI accepted as redirect",
                )]
        return []


@register
class EmailInCommentCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-014", name="Email address in an HTML comment", severity=Severity.INFO,
        summary=("An HTML comment contains an email address. Comments ship to every visitor "
                 "and are a reliable source for spear-phishing lists."),
        remediation="Move author notes out of production templates.",
        cwe=("CWE-200",), owasp=("A05:2021",), tags=("disclosure", "comments"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for comment in subject.comments:
            match = _EMAIL.search(comment)
            if not match:
                continue
            return [self.finding(
                url=subject.url,
                summary="Comment contains " + match.group(0),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(matched=(comment[:160],)),
                slot="email-comment", title="Email address leaked in HTML comment",
            )]
        return []


@register
class DebugTokenHeaderCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-015", name="Framework profiler token exposed", severity=Severity.MEDIUM,
        summary=("X-Debug-Token or X-Debug-Token-Link is present, which means the Symfony "
                 "profiler is reachable. The profiler exposes request data, SQL and "
                 "configuration, and is authenticated by nothing."),
        remediation="Disable the profiler in production and remove the toolkit bundle.",
        cwe=("CWE-215",), owasp=("A05:2021",), tags=("disclosure", "debug"), cost=0,
    )

    HEADERS = ("x-debug-token", "x-debug-token-link")

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        hits = [(name, subject.snapshot.header(name)) for name in self.HEADERS]
        hits = [(n, v) for n, v in hits if v]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="Profiler header(s): " + ", ".join(n for n, _ in hits),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="\n".join(n + ": " + v for n, v in hits)),
            slot="debug-token", title="Profiler token exposed",
        )]


@register
class SecurityTxtWithoutContactCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-INF-016", name="security.txt without Contact", severity=Severity.INFO,
        summary=("A security.txt exists but has no Contact field, so a researcher has no "
                 "address to report to. RFC 9116 requires at least one."),
        remediation="Add Contact: mailto:security@example.com and an Expires date.",
        cwe=("CWE-1059",), owasp=("A05:2021",), tags=("governance", "disclosure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        snap = await ctx.get(subject.root + ".well-known/security.txt", cache=False)
        if snap is None or snap.error or not snap.is_text or snap.status != 200:
            return []
        body = snap.text(20_000)
        if "Contact:" in body:
            return []
        return [self.finding(
            url=subject.root + ".well-known/security.txt",
            summary="security.txt has no Contact field.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=body[:200]),
            slot="security-txt", title="security.txt without Contact",
        )]


@register
class SpecListsInternalPathsCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-DOC-002", name="API spec advertises internal paths", severity=Severity.INFO,
        summary=("The published OpenAPI document lists paths containing /internal, /admin or "
                 "/debug. Even when those routes require auth, the spec is a map of what to "
                 "try next."),
        remediation="Publish a filtered spec, or mark internal operations with x-internal and strip them.",
        cwe=("CWE-200",), owasp=("A01:2021",), tags=("apidocs", "disclosure"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        for path in ("openapi.json", "swagger.json"):
            snap = await ctx.get(subject.root + path, cache=False)
            if snap is None or snap.error or not snap.is_text or snap.status != 200:
                continue
            body = snap.text(200_000)
            hits = [token for token in ("/internal", "/admin", "/debug") if token in body]
            if not hits:
                continue
            return [self.finding(
                url=subject.root + path,
                summary="The spec mentions " + ", ".join(hits) + ".",
                confidence=Confidence.FIRM,
                evidence=Evidence(request=snap.request.render(), response=body[:300],
                                  matched=tuple(hits)),
                slot="spec-internal", title="API spec lists internal paths",
            )]
        return []


@register
class JsonpCallbackCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-API-001", name="JSONP callback is reflected", severity=Severity.MEDIUM,
        summary=("A JSON endpoint reflects a callback parameter as executable JavaScript. "
                 "Any site can therefore read the response cross-origin, and the endpoint "
                 "usually sends credentials with it."),
        remediation="Drop JSONP; use CORS with an allow-list.",
        cwe=("CWE-79", "CWE-942"), owasp=("A03:2021",), tags=("api", "cors"), cost=2,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        names = [n for n, _ in _query_pairs(subject.url)]
        candidates = [n for n in names if n.lower() in ("callback", "jsonp", "cb")]
        if not candidates:
            return []
        name = candidates[0]
        snap = await ctx.get(_with_param(subject.url, name, "lhprobe"), cache=False)
        if snap is None or snap.error or not snap.is_text:
            return []
        body = snap.text(20_000)
        if not body.lstrip().startswith("lhprobe("):
            return []
        return [self.finding(
            url=subject.url,
            summary="Callback parameter " + name + " wraps the response in lhprobe(...).",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=body[:200]),
            slot="jsonp", title="JSONP callback reflected",
        )]


@register
class TypeMetaAllowedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-GQL-004", name="GraphQL allows __type queries", severity=Severity.MEDIUM,
        summary=("Introspection is disabled, but the __type meta-field still answers. "
                 "Security through disabling introspection is therefore only cosmetic: the "
                 "schema can be walked type by type."),
        remediation="Disable introspection and __type in production, or require auth.",
        cwe=("CWE-200",), owasp=("A01:2021",), tags=("graphql", "api"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = subject.root + "graphql?query=%7B__type(name%3A%22Query%22)%7Bname%7D%7D"
        snap = await ctx.get(url, cache=False)
        if snap is None or snap.error or not snap.is_text:
            return []
        body = snap.text(20_000)
        if '"name"' not in body or "__type" in body.lower() and "errors" in body:
            return []
        if '"data"' not in body:
            return []
        return [self.finding(
            url=url,
            summary="A __type query returned data while introspection is off.",
            confidence=Confidence.FIRM,
            evidence=Evidence(request=snap.request.render(), response=body[:300]),
            slot="gql-type", title="GraphQL __type reachable",
        )]


@register
class TokenInGetFormCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-FRM-003", name="Token submitted with GET", severity=Severity.LOW,
        summary=("A form carries a CSRF-token-like field but submits with GET, so the token "
                 "ends up in the URL, logs and Referer. Double-submit protection becomes "
                 "leaky."),
        remediation="Submit token-bearing forms with POST and keep the token in the body.",
        cwe=("CWE-598",), owasp=("A01:2021",), tags=("forms", "csrf"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for form in subject.forms:
            if (form.method or "").lower() != "get":
                continue
            if not any(_TOKENISH.search(field.name or "") for field in form.fields):
                continue
            return [self.finding(
                url=subject.url,
                summary="A GET form carries a token field.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(matched=(form.action[:120],)),
                slot="token-get", title="Token submitted via GET",
            )]
        return []


@register
class CertificateExpiryCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TLS-005", name="Certificate expires within 14 days", severity=Severity.LOW,
        summary=("The leaf certificate expires in under two weeks. Renewal automation "
                 "either is missing or has been failing silently; when it lapses every "
                 "browser shows an interstitial."),
        remediation="Renew now and alert on certificate age before it becomes an outage.",
        cwe=("CWE-298",), owasp=("A02:2021",), tags=("tls", "operations"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.scheme != "https":
            return []
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend

            pem = ssl.get_server_certificate((subject.host, subject.port))
            cert = x509.load_pem_x509_certificate(pem.encode(), default_backend())
            # not_valid_after is deprecated (and returns a naive datetime); prefer
            # the UTC accessor when the installed cryptography provides it. This
            # surfaced as a warning on the first real-site scan, not in the tests.
            not_after = getattr(cert, "not_valid_after_utc", None) or (
                cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
            )
        except Exception:
            return []
        # Aware-vs-naive: not_valid_after_utc returns a timezone-aware datetime, so the
        # right-hand side must be one too. utcnow() is naive and raised, which made the
        # whole check error out silently - the lab caught it immediately.
        days = (not_after - dt.datetime.now(dt.timezone.utc)).days
        if days > 14:
            return []
        return [self.finding(
            url=subject.origin,
            # Already-expired certificates arrive here as negative days; saying
            # "expires in -4255 day(s)" is technically true and reads as a bug.
            summary=("Certificate expired " + str(-days) + " day(s) ago."
                     if days < 0 else
                     "Certificate expires in " + str(days) + " day(s)."),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(note="notAfter: " + str(not_after)),
            slot="cert-expiry", title="Certificate close to expiry",
        )]


@register
class TokenInLocalStorageCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-TOK-003", name="Token stored in localStorage", severity=Severity.INFO,
        summary=("Inline script writes an auth token into localStorage. Any XSS on the "
                 "origin can read it, and unlike a cookie it is not scoped by HttpOnly."),
        remediation="Keep session material in an HttpOnly cookie; if a token is needed in JS, "
                    "keep it in memory and short-lived.",
        cwe=("CWE-922",), owasp=("A02:2021",), tags=("tokens", "javascript"), cost=0,
    )

    PATTERN = re.compile(r"localStorage\.setItem\(\s*['\"][^'\"]*(token|jwt|auth)[^'\"]*['\"]", re.I)

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for script in subject.inline_js:
            match = self.PATTERN.search(script)
            if not match:
                continue
            return [self.finding(
                url=subject.url,
                summary="localStorage holds a " + match.group(1) + " value.",
                confidence=Confidence.FIRM,
                evidence=Evidence(matched=(script[max(0, match.start() - 30):match.end() + 30],)),
                slot="localstorage-token", title="Auth token in localStorage",
            )]
        return []


@register
class SecretsInWindowGlobalCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SEC-002", name="Secret keys assigned to a window global", severity=Severity.MEDIUM,
        summary=("An inline script assigns an object containing password/secret/token keys to "
                 "a window global. Every visitor can read it, and it usually mirrors server "
                 "configuration."),
        remediation="Render configuration server-side; never ship secrets to the client.",
        cwe=("CWE-200", "CWE-798"), owasp=("A05:2021",), tags=("secrets", "javascript"), cost=0,
    )

    PATTERN = re.compile(r"window\.__[A-Z0-9_]+__\s*=\s*\{[^}]{0,400}", re.S)

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for script in subject.inline_js:
            match = self.PATTERN.search(script)
            if not match:
                continue
            block = match.group(0)
            if not re.search(r"(secret|password|api_?key|token)", block, re.I):
                continue
            return [self.finding(
                url=subject.url,
                summary="A window global contains secret-looking keys.",
                confidence=Confidence.FIRM,
                evidence=Evidence(matched=(block[:200],)),
                slot="window-secret", title="Secrets in a window global",
            )]
        return []


@register
class PoweredByVersionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-017", name="X-Powered-By exposes a version", severity=Severity.INFO,
        summary=("X-Powered-By names the framework and its version. It is the cheapest "
                 "fingerprint an attacker gets and carries no benefit for the user."),
        remediation="Remove X-Powered-By, or set it to a constant with no version.",
        cwe=("CWE-200",), owasp=("A05:2021",), tags=("disclosure", "headers"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        value = subject.snapshot.header("x-powered-by").strip()
        if not value or not re.search(r"\d+\.\d+", value):
            return []
        return [self.finding(
            url=subject.url,
            summary="X-Powered-By: " + value[:80],
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="X-Powered-By: " + value),
            slot="powered-by", title="X-Powered-By leaks a version",
        )]


def _query_pairs(url: str):
    from urllib.parse import parse_qsl, urlsplit

    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


def _with_param(url: str, name: str, value: str) -> str:
    from lowhunt.utils import with_params

    return with_params(url, {name: value})
