"""API depth: protocol-level defects behind the request/response boundary.

The checks here do not look for markup or headers. They send two otherwise
identical requests and compare what the server *did*: whether a method override
header changes the operation, whether Content-Type changes an authorization
decision, whether GraphQL accepts batched operations or state-changing GET
mutations, and whether an OAuth authorization request skips modern defenses.

Every finding is a differential or a protocol fact, not a keyword match. The
probe sets are deliberately small and bounded by ``ctx.claim`` so a large crawl
cannot turn them into a denial-of-service against the target.
"""

from __future__ import annotations

import json
import re
from typing import Iterable
from urllib.parse import parse_qsl, quote, urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity, Target

_CALLBACK_MARKERS = {"code", "access_token", "id_token"}
_OVERRIDE_HEADERS = ("X-HTTP-Method-Override", "X-Method-Override")
_DELETE_MARKER = re.compile(r'"method"\s*:\s*"DELETE"|"deleted"\s*:\s*true', re.I)


def _json_object(text: str) -> dict | None:
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


@register
class MethodOverrideCheck(TargetCheck):
    """A header that rewrites the HTTP method turns a read into a write."""

    meta = CheckMeta(
        id="LH-API-002", name="HTTP method override header honoured", severity=Severity.MEDIUM,
        summary=("The endpoint changes the operation it performs when `X-HTTP-Method-Override` "
                 "or `X-Method-Override` is supplied. Frameworks that allow this let a client "
                 "bypass method-based access controls and WAF rules that only inspect the "
                 "request line."),
        remediation=("Disable method-override headers at the framework or reverse proxy, or "
                     "apply the same authentication and authorization checks to the overridden "
                     "method as to a real DELETE/PATCH/PUT."),
        cwe=("CWE-650",), owasp=("A04:2021",), tags=("api", "method", "authz"),
        aggressive=True, cost=6,
    )

    PATHS = ("api/override", "api/items/1")

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if not ctx.config.aggressive:
            return []
        findings: list[Finding] = []
        headers = {"Accept": "application/json",
                   "Content-Type": "application/x-www-form-urlencoded"}
        for path in self.PATHS:
            if not ctx.claim("api.method-override", 4):
                break
            url = ctx.url(path)
            base = await ctx.post(url, data="action=read", headers=headers)
            if base is None or base.error:
                continue
            for header in _OVERRIDE_HEADERS:
                if not ctx.claim("api.method-override", 4):
                    break
                altered = dict(headers, **{header: "DELETE"})
                probe = await ctx.post(url, data="action=read", headers=altered)
                if probe is None or probe.error:
                    continue
                body = probe.text(2000)
                if not _DELETE_MARKER.search(body) or body == base.text(2000):
                    continue
                findings.append(self.finding(
                    url=url,
                    summary=("Sending " + header + ": DELETE changed the operation from "
                             "the request line's POST."),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request="POST " + url + "\n" + header + ": DELETE\n\naction=read",
                        response=body[:400],
                        matched=(header + ": DELETE",),
                        note="baseline response: " + base.text(160)[:160],
                    ),
                    slot="method-override:" + path + ":" + header,
                ))
                return findings
        return findings


@register
class ContentTypeDifferentialCheck(TargetCheck):
    """The same body parsed as JSON and as a form yields different privileges."""

    meta = CheckMeta(
        id="LH-API-003", name="Content-Type parser differential", severity=Severity.HIGH,
        summary=("Two requests carrying the same body but different Content-Type values reach "
                 "different authorization outcomes. A front-end proxy or WAF that parses one "
                 "format and the application that parses the other can disagree about who the "
                 "caller is, which is a classic authentication bypass."),
        remediation=("Parse the request body once, enforce authorization on the parsed result "
                     "rather than on raw text, and reject bodies whose Content-Type does not "
                     "match the endpoint contract."),
        cwe=("CWE-436",), owasp=("A08:2021",), tags=("api", "parser", "authz"),
        aggressive=True, cost=4,
    )

    BODY = '{"role":"admin","user":"guest"}'
    PATHS = ("api/ct-diff", "api/auth")

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if not ctx.config.aggressive:
            return []
        for path in self.PATHS:
            if not ctx.claim("api.ct-diff", 2):
                break
            url = ctx.url(path)
            json_snap = await ctx.post(url, data=self.BODY,
                                       headers={"Content-Type": "application/json"})
            form_snap = await ctx.post(url, data=self.BODY,
                                       headers={"Content-Type": "application/x-www-form-urlencoded"})
            if json_snap is None or form_snap is None:
                continue
            jdoc = _json_object(json_snap.text(2000))
            fdoc = _json_object(form_snap.text(2000))
            if jdoc is None or fdoc is None:
                continue
            if bool(jdoc.get("admin")) == bool(fdoc.get("admin")):
                continue
            granted = "application/json" if jdoc.get("admin") else "application/x-www-form-urlencoded"
            return [self.finding(
                url=url,
                summary=("The same body granted admin when sent as " + granted
                         + " but not as the other Content-Type."),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request="POST " + url + "\nContent-Type: application/json\n\n" + self.BODY,
                    response="application/json -> " + json.dumps(jdoc)[:200]
                             + "\nform -> " + json.dumps(fdoc)[:200],
                    matched=(granted,),
                ),
                slot="ct-diff:" + path,
            )]
        return []


@register
class GraphQLBatchingCheck(TargetCheck):
    """A GraphQL endpoint that accepts an array of operations enables alias abuse."""

    meta = CheckMeta(
        id="LH-GQL-005", name="GraphQL batching accepted", severity=Severity.MEDIUM,
        summary=("The GraphQL endpoint answers a JSON array of operations in one HTTP request. "
                 "Batching multiplies the work per request, which defeats per-request rate "
                 "limits and makes credential-stuffing and alias-based resource exhaustion "
                 "cheap."),
        remediation=("Reject array-shaped GraphQL bodies at the gateway, or enforce depth, "
                     "alias-count and cost budgets across the entire batch."),
        cwe=("CWE-770",), owasp=("A04:2021",), tags=("graphql", "api", "dos"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if not ctx.claim("api.gql-batch", 1):
            return []
        url = ctx.root + "graphql"
        body = '[{"query":"{__typename}"},{"query":"{__typename}"}]'
        snap = await ctx.post(url, data=body, headers={"Content-Type": "application/json"})
        if snap is None or snap.error:
            return []
        try:
            parsed = json.loads(snap.text(20_000))
        except ValueError:
            return []
        if not isinstance(parsed, list) or len(parsed) < 2:
            return []
        return [self.finding(
            url=url,
            summary="The endpoint answered a batched array of " + str(len(parsed)) + " operations.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request="POST " + url + "\nContent-Type: application/json\n\n" + body,
                response=snap.text(400),
            ),
            slot="gql-batch",
        )]


@register
class GraphQLGetMutationCheck(TargetCheck):
    """A state-changing GraphQL operation accepted over GET is CSRF-able."""

    meta = CheckMeta(
        id="LH-GQL-006", name="GraphQL mutation accepted over GET", severity=Severity.MEDIUM,
        summary=("A `mutation` query in a GET URL executed and returned application data. "
                 "GET requests are cached, logged and sent by cross-site links and images, so "
                 "state-changing operations over GET are reachable without a CSRF token."),
        remediation=("Serve GraphQL mutations only over POST with an authenticated CSRF "
                     "defense; reject GET requests whose query contains `mutation`."),
        cwe=("CWE-352",), owasp=("A01:2021",), tags=("graphql", "api", "csrf"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if not ctx.claim("api.gql-get-mutation", 1):
            return []
        query = "mutation{deleteUser(id:1){ok}}"
        url = ctx.root + "graphql?query=" + quote(query, safe="")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _json_object(snap.text(20_000))
        if not doc or "errors" in doc or not isinstance(doc.get("data"), dict):
            return []
        for value in doc["data"].values():
            if isinstance(value, dict) and (value.get("ok") or value.get("success")):
                return [self.finding(
                    url=url,
                    summary="A GraphQL mutation executed from a GET query string.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=snap.text(300),
                        matched=("mutation",),
                    ),
                    slot="gql-get-mutation",
                )]
        return []


@register
class OAuthImplicitFlowCheck(ObservationCheck):
    """An authorization request asking for tokens in the front channel."""

    meta = CheckMeta(
        id="LH-OAU-003", name="OAuth implicit flow requested", severity=Severity.MEDIUM,
        summary=("An authorization request uses `response_type=token` or `id_token`, which "
                 "returns the access token in the browser URL. Tokens in fragments are exposed "
                 "to scripts on the redirect page, browser history and referrer leakage."),
        remediation=("Use the authorization code flow with PKCE and exchange the code "
                     "server-side; stop issuing tokens through the implicit flow."),
        cwe=("CWE-757", "CWE-200"), owasp=("A02:2021",), tags=("oauth", "tokens"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if subject.snapshot.error:
            return []
        params = dict(parse_qsl(urlsplit(subject.url).query, keep_blank_values=True))
        names = {k.lower() for k in params}
        if not (names & _CALLBACK_MARKERS) and "client_id" in names:
            response_type = (params.get("response_type") or "").lower()
            if "token" in response_type:
                return [self.finding(
                    url=subject.url,
                    summary="Authorization request asks for response_type=" + response_type + ".",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(request=subject.snapshot.request.render(),
                                      matched=("response_type=" + response_type,)),
                    slot="oauth-implicit",
                )]
        return []


@register
class OAuthNoPkceCheck(ObservationCheck):
    """An authorization code request with no proof key for code exchange."""

    meta = CheckMeta(
        id="LH-OAU-004", name="OAuth authorization code flow without PKCE",
        severity=Severity.MEDIUM,
        summary=("An authorization request uses `response_type=code` but carries no "
                 "`code_challenge`. Without PKCE, an intercepted authorization code can be "
                 "exchanged by anyone, including on public clients that cannot hold a secret."),
        remediation=("Generate a fresh `code_challenge` (S256) per authorization request and "
                     "require `code_verifier` at the token endpoint, even for confidential clients."),
        cwe=("CWE-757",), owasp=("A02:2021", "A07:2021"), tags=("oauth", "tokens"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if subject.snapshot.error:
            return []
        params = dict(parse_qsl(urlsplit(subject.url).query, keep_blank_values=True))
        names = {k.lower() for k in params}
        if names & _CALLBACK_MARKERS or "client_id" not in names:
            return []
        if (params.get("response_type") or "").lower() != "code":
            return []
        if "code_challenge" in names or "code_challenge_method" in names:
            return []
        return [self.finding(
            url=subject.url,
            summary="Authorization code request carries no code_challenge (PKCE).",
            confidence=Confidence.FIRM,
            evidence=Evidence(
                request=subject.snapshot.request.render(),
                matched=tuple(sorted(names)),
                note="Confirm this is a live authorization endpoint before filing.",
            ),
            slot="oauth-no-pkce",
        )]
