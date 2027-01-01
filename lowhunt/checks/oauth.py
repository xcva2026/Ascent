"""OAuth / OIDC authorization request hygiene.

An authorization request without ``state`` is open to login CSRF: an attacker
completes the flow with their own account and hands the victim a ``?code=`` that
silently logs the victim into the attacker's session. Everything the victim then
does - uploads, messages, payment methods - lands in the attacker's account.

Detected purely from crawled URLs, so it costs nothing. The check is
deliberately conservative: it needs an OAuth-shaped query, and it does not report
``state`` quality (length, entropy) because that requires the server's intent.
"""

from __future__ import annotations


from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_OAUTH_MARKERS = {"response_type", "client_id", "redirect_uri", "scope"}
_STATE_NAMES = {"state", "nonce"}

#: a raw `code=` in a URL is the *callback*, not the request - not our target
_CALLBACK_MARKERS = {"code", "id_token", "access_token"}


@register
class OAuthStateCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-OAU-001",
        name="OAuth authorization request without state",
        severity=Severity.LOW,
        summary=(
            "An authorization request carries `response_type`/`client_id` but no "
            "`state` parameter. Without it the client cannot bind the callback to "
            "the browser that started the flow, which enables login CSRF: the "
            "victim is logged into an account the attacker controls."
        ),
        remediation=(
            "Generate a cryptographically random `state` per authorization request, "
            "store it in the session, and reject any callback whose `state` does not "
            "match. Use PKCE (`code_challenge`) as well for public clients."
        ),
        cwe=("CWE-352", "CWE-384"),
        owasp=("A01:2021", "A07:2021"),
        tags=("oauth", "session", "csrf"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []

        parts = urlsplit(subject.url)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if not params:
            return []

        names = {k.lower() for k in params}
        if not (names & _OAUTH_MARKERS):
            return []
        if names & _CALLBACK_MARKERS:
            return []                      # this is the callback, not the request
        if names & _STATE_NAMES:
            return []

        return [self.finding(
            url=subject.url,
            summary=(
                "Authorization request carries "
                + ", ".join(sorted(names & _OAUTH_MARKERS))
                + " but no state parameter."
            ),
            confidence=Confidence.FIRM,
            evidence=Evidence(
                request=snap.request.render(),
                matched=tuple(sorted(params)),
                note=(
                    "Confirm this URL is a live authorization endpoint rather than a "
                    "documentation link before filing."
                ),
            ),
            slot="oauth-no-state",
        )]


@register
class OAuthRedirectUriCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-OAU-002",
        name="OAuth redirect_uri looks over-broad",
        severity=Severity.LOW,
        summary=(
            "The `redirect_uri` carries a wildcard, a fragment, or a path that ends at "
            "the origin root. Any of the three widens where the authorization code can "
            "be delivered, and the first two are specifically how code interception "
            "gets set up."
        ),
        remediation=(
            "Register exact `redirect_uri` values, compared with a full string match "
            "after normalisation. Never allow wildcards or fragments, and reject "
            "requests whose URI is not in the registered set."
        ),
        cwe=("CWE-601", "CWE-183"),
        owasp=("A01:2021",),
        tags=("oauth", "redirect"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []
        parts = urlsplit(subject.url)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        redirect = params.get("redirect_uri") or params.get("redirect_url") or ""
        if not redirect:
            return []

        problems: list[str] = []
        if "*" in redirect:
            problems.append("contains a wildcard")
        parsed = urlsplit(redirect)
        if parsed.fragment:
            problems.append("contains a fragment (ignored by servers, honoured by browsers)")
        if parsed.path in ("", "/"):
            problems.append("targets the bare origin root")
        if not problems:
            return []

        return [self.finding(
            url=subject.url,
            summary="redirect_uri " + "; ".join(problems) + ".",
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(
                request=snap.request.render(),
                matched=(redirect,),
            ),
            slot="oauth-redirect-uri",
            detail="\n".join(f"- {p}" for p in problems),
        )]
