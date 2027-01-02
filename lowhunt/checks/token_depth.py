"""JWT header trust: where the verifier is told to find the signing key.

`alg: none` and missing `exp` are covered in ``tokens.py``. These two are about
the key pointer: a token that names a remote JWKS (`jku`, `x5u`) or embeds its
own key (`jwk`) is asking the verifier to trust a key the token itself chose.
If the verifier follows it, anyone can mint a valid token.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.checks.tokens import decode_jwt, iter_jwts
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import excerpt_around

_REMOTE_KEYS = ("jku", "x5u")


@register
class JwtRemoteKeyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-TOK-005", name="JWT header points the verifier at a remote key",
        severity=Severity.MEDIUM,
        summary=("A JWT carries a `jku` or `x5u` header naming an external URL. "
                 "A verifier that fetches the key from that URL trusts whatever key "
                 "the token chose, so an attacker can sign their own token and have "
                 "it accepted."),
        remediation=("Ignore `jku`/`x5u` in untrusted tokens and select keys from a "
                     "fixed, allowlisted JWKS endpoint; pin the accepted algorithms."),
        cwe=("CWE-347", "CWE-918"), owasp=("A02:2021", "A07:2021"),
        tags=("tokens", "jwt", "auth"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_text:
            return []
        body = subject.text[:400_000]
        findings: list[Finding] = []
        for token in iter_jwts(body):
            header, _payload = decode_jwt(token)
            if not header:
                continue
            for key in _REMOTE_KEYS:
                value = str(header.get(key) or "").strip()
                if not value.startswith(("http://", "https://")):
                    continue
                findings.append(self.finding(
                    url=subject.url,
                    summary=f"JWT header `{key}` points at {value}.",
                    confidence=Confidence.FIRM,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=excerpt_around(body, token, 100),
                        matched=(key + "=" + value,),
                        note="Confirm the verifier actually fetches this URL.",
                    ),
                    slot="jwt-" + key,
                ))
                break
            if len(findings) >= 3:
                break
        return findings


@register
class JwtEmbeddedKeyCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-TOK-006", name="JWT embeds its own verification key", severity=Severity.MEDIUM,
        summary=("A JWT header contains a `jwk` object - the public key the token "
                 "says should be used to verify it. A verifier that honours it accepts "
                 "any token signed with the embedded key."),
        remediation=("Never trust a key supplied inside the token. Resolve the key "
                     "from the server's own key store by `kid` and reject tokens that "
                     "carry `jwk`."),
        cwe=("CWE-347",), owasp=("A02:2021", "A07:2021"),
        tags=("tokens", "jwt", "auth"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_text:
            return []
        body = subject.text[:400_000]
        for token in iter_jwts(body):
            header, _payload = decode_jwt(token)
            if not header or not isinstance(header.get("jwk"), dict):
                continue
            return [self.finding(
                url=subject.url,
                summary="JWT header embeds a `jwk` key object.",
                confidence=Confidence.FIRM,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=excerpt_around(body, token, 100),
                    matched=("jwk",),
                    note="Confirm the verifier uses the embedded key instead of its store.",
                ),
                slot="jwt-jwk",
            )]
        return []
