"""Token handling: JSON Web Tokens and credentials placed in URLs.

Two independent leaks that both end up in the same place - logs, browser
history, and ``Referer`` headers:

* a JWT that is structurally broken (``alg: none``, or no ``exp``) and is
  handled by the application as if it were a session;
* a credential-shaped query parameter on any crawled URL.

Neither requires holding a valid session, so both are reachable from an
unauthenticated scan. Signature verification is deliberately out of scope: it
needs the key, and a check that cannot verify should not pretend to.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import excerpt_around, param_names

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")

_SENSITIVE_PARAM = re.compile(
    r"^(access_?token|auth_?token|id_?token|refresh_?token|token|session|sessionid|"
    r"sid|jwt|api_?key|apikey|secret|password|passwd|pwd|key|signature|sig|"
    r"credential|authorization|code)$",
    re.I,
)


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + padding)


def iter_jwts(text: str) -> Iterable[str]:
    """Every JWT-shaped token in ``text``, in order, without duplicates."""
    seen: set[str] = set()
    for match in _JWT.finditer(text or ""):
        token = match.group(0)
        if token not in seen:
            seen.add(token)
            yield token


def decode_jwt(token: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Best-effort header/payload decode. Never raises."""
    parts = token.split(".")
    if len(parts) != 3:
        return None, None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error):
        return None, None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None, None
    return header, payload


@register
class JwtWeaknessCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-TOK-001",
        name="Structurally weak JWT",
        severity=Severity.LOW,
        summary=(
            "A JWT is handled as a session credential but declares `alg: none` or "
            "carries no `exp` claim. An unsigned token is forgeable by anyone; a "
            "token without expiry stays valid until the signing key is rotated, "
            "which in practice means indefinitely."
        ),
        remediation=(
            "Reject `alg: none` on the verifier side and pin the accepted algorithm "
            "explicitly. Always set `exp` (and `iat`/`nbf`) and enforce it. Rotate "
            "the signing key on any suspicion of token theft."
        ),
        cwe=("CWE-347", "CWE-613"),
        owasp=("A02:2021", "A07:2021"),
        tags=("tokens", "jwt", "session"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_text:
            return []

        body = subject.text[:400_000]
        if not body:
            return []

        findings: list[Finding] = []
        seen: set[str] = set()
        for match in _JWT.finditer(body):
            token = match.group(0)
            if token in seen:
                continue
            seen.add(token)
            header, payload = decode_jwt(token)
            if header is None or payload is None:
                continue

            problems: list[str] = []
            algorithm = str(header.get("alg", "")).lower()
            if algorithm in ("none", ""):
                problems.append("alg is 'none' (token is unsigned)")
            if "exp" not in payload:
                problems.append("no exp claim (token never expires)")
            if not problems:
                continue

            findings.append(self.finding(
                url=subject.url,
                summary="A JWT in the response has: " + "; ".join(problems) + ".",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=excerpt_around(body, token, 120),
                    matched=tuple(problems),
                    note=(
                        f"header={json.dumps(header, ensure_ascii=False)[:200]} "
                        f"claims={sorted(payload)[:12]}"
                    ),
                ),
                slot=f"jwt:{algorithm}:{'exp' in payload}",
                title="Weak JWT structure",
            ))
            if len(findings) >= 3:
                break
        return findings


@register
class CredentialInUrlCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-TOK-002",
        name="Credential-shaped parameter in URL",
        severity=Severity.LOW,
        summary=(
            "A crawled URL carries a parameter named like a credential or session "
            "token. URL contents are recorded by reverse proxies, CDNs, browser "
            "history and every analytics script, and are forwarded to third parties "
            "through `Referer` - none of which applies to a header or a cookie."
        ),
        remediation=(
            "Move the value into an `Authorization` header or an HttpOnly cookie. If "
            "the endpoint is a redirect target that must carry a value, use a "
            "single-use, short-lived code and exchange it server-side."
        ),
        cwe=("CWE-598", "CWE-200"),
        owasp=("A01:2021", "A02:2021"),
        tags=("tokens", "session", "disclosure"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = param_names(subject.url)
        hits = [n for n in names if _SENSITIVE_PARAM.match(n)]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="URL carries credential-shaped parameter(s): " + ", ".join(hits) + ".",
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(
                request=subject.snapshot.request.render() if subject.snapshot else "",
                matched=tuple(hits),
                note=(
                    "The name is a heuristic - confirm the value is actually "
                    "sensitive before filing. `?token=` for a pagination cursor is "
                    "not a finding."
                ),
            ),
            slot=f"credential-param:{','.join(sorted(hits))}",
            title="Sensitive value in the query string",
        )]

#: three base64url segments; [.] instead of an escaped dot keeps the pattern
#: readable in this file and in the patch that added it
_JWT_PATTERN = re.compile("[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{5,}")


@register
class JwtWeakKeyCheck(ObservationCheck):
    """A JWT signed with a guessable key: proven by arithmetic, zero requests."""

    meta = CheckMeta(
        id="LH-TOK-004",
        name="JWT signed with a guessable key",
        severity=Severity.HIGH,
        summary=("The HMAC matches a dictionary key, so anyone can mint a token with any "
                 "claims. This is account takeover by arithmetic, not by exploit."),
        remediation=("Rotate the signing key to a random secret of at least 32 bytes, keep "
                     "it out of source control, and never ship it to the client."),
        cwe=("CWE-326", "CWE-798"),
        owasp=("A02:2021", "A07:2021"),
        tags=("auth", "jwt", "crypto"),
        cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        from lowhunt import jwtdepth

        snapshot = getattr(subject, "snapshot", subject)
        haystack = snapshot.text(200_000)
        for cookie in getattr(snapshot, "cookies", ()) or ():
            haystack += " " + str(getattr(cookie, "value", ""))
        #: a list, not a generator: the engine awaits this coroutine, and an async
        #: generator cannot be awaited (that mistake made the check silently fail on
        #: every page - 0 findings, one check_error per page, nothing in the report)
        findings = []
        seen = set()
        for match in _JWT_PATTERN.finditer(haystack):
            token = match.group(0)
            if token in seen:
                continue
            seen.add(token)
            info = jwtdepth.inspect(token)
            if not info or not info["weak_keys"]:
                continue
            findings.append(self.finding(
                url=getattr(subject, "url", getattr(snapshot, "url", "")),
                summary=("The JWT is signed with the guessable key %r (%s); the signature "
                         "can be recomputed for any claims.") % (info["weak_keys"][0], info["alg"]),
                confidence=Confidence.CONFIRMED,
                slot=token[:12],
                # keyword form on purpose: meta={...} would arrive nested one level
                # down and every reader would see {"meta": {...}}
                weak_key=info["weak_keys"][0],
                alg=info["alg"],
                kid=info["kid"],
                proof="confirmed",
            ))
        return findings

