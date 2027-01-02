"""TLS policy depth and GraphQL schema leaks.

Three checks that close the gap between "the certificate is valid" and "the
handshake is safe", plus one for schema enumeration without introspection.

The TLS classifiers are pure functions so the tests do not need a server.
"""

from __future__ import annotations

import socket
import ssl
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES_", "NULL", "EXPORT", "MD5", "ANON")


def protocol_is_weak(name: str | None) -> bool:
    return bool(name) and name in WEAK_PROTOCOLS


def cipher_is_weak(name: str | None) -> bool:
    if not name:
        return False
    upper = name.upper()
    return any(token in upper for token in WEAK_CIPHER_TOKENS)


def cert_key_is_weak(key_bits: int | None, sig_hash: str | None,
                     key_type: str = "") -> bool:
    """RSA below 2048 bits, EC below 256 bits, or a SHA-1/MD5 signature."""
    upper = (key_type or "").upper()
    if key_bits is not None:
        if upper.startswith("RSA") and key_bits < 2048:
            return True
        if ("EC" in upper or "ELLIPTIC" in upper) and key_bits < 256:
            return True
    if sig_hash and sig_hash.lower() in ("sha1", "md5"):
        return True
    return False


def _handshake(host: str, port: int, minimum=None, maximum=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if minimum is not None:
        context.minimum_version = minimum
    if maximum is not None:
        context.maximum_version = maximum
    with socket.create_connection((host, port), timeout=6) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls_sock:
            return tls_sock.version(), tls_sock.cipher()


@register
class WeakProtocolCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TLS-003", name="TLS 1.0 or 1.1 still accepted", severity=Severity.MEDIUM,
        summary=("The endpoint completes a handshake with TLS 1.0 or 1.1. Both are "
                 "deprecated by RFC 8996 and blocked by current browsers, so offering "
                 "them only helps an attacker who can force a downgrade."),
        remediation="Disable TLS 1.0/1.1 in the server configuration; keep 1.2 and 1.3.",
        cwe=("CWE-326", "CWE-757"), owasp=("A02:2021",), tags=("tls", "transport"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.scheme != "https":
            return []
        try:
            version, _cipher = _handshake(subject.host, subject.port,
                                          minimum=ssl.TLSVersion.TLSv1,
                                          maximum=ssl.TLSVersion.TLSv1)
        except (OSError, ssl.SSLError, ValueError):
            return []
        if not protocol_is_weak(version):
            return []
        return [self.finding(
            url=subject.origin,
            summary="A TLS 1.0 handshake succeeded (" + str(version) + ").",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(note="handshake negotiated " + str(version)),
            slot="tls10", title="Deprecated TLS version accepted",
        )]


@register
class WeakCipherCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TLS-004", name="Weak cipher negotiated", severity=Severity.MEDIUM,
        summary=("The default handshake selects a cipher from the weak family (RC4, "
                 "3DES, DES, NULL, EXPORT or anonymous). Modern clients never ask for "
                 "these, so their presence means the server still advertises them."),
        remediation="Restrict the cipher list to AEAD suites (AES-GCM, CHACHA20).",
        cwe=("CWE-327",), owasp=("A02:2021",), tags=("tls", "crypto"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.scheme != "https":
            return []
        try:
            _version, cipher = _handshake(subject.host, subject.port)
        except (OSError, ssl.SSLError, ValueError):
            return []
        name = cipher[0] if cipher else None
        if not cipher_is_weak(name):
            return []
        return [self.finding(
            url=subject.origin,
            summary="Negotiated cipher " + str(name) + " is in the weak family.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(note="cipher: " + str(cipher)),
            slot="weak-cipher", title="Weak TLS cipher negotiated",
        )]


@register
class GraphQLFieldSuggestionCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-GQL-003", name="GraphQL leaks field names through suggestions",
        severity=Severity.INFO,
        summary=("Introspection is off, but an invalid field produces a 'Did you mean' "
                 "suggestion, which enumerates the schema one field at a time."),
        remediation="Disable field suggestions in production GraphQL servers.",
        cwe=("CWE-200",), owasp=("A01:2021",), tags=("graphql", "api", "disclosure"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = subject.root + "graphql?query=%7Bnosuchfield%7D"
        snap = await ctx.get(url, cache=False)
        if snap is None or snap.error or not snap.is_text:
            return []
        body = snap.text(20_000)
        if "Did you mean" not in body and "Cannot query field" not in body:
            return []
        return [self.finding(
            url=url,
            summary="An invalid field returned a schema hint instead of a generic error.",
            confidence=Confidence.FIRM,
            evidence=Evidence(request=snap.request.render(), response=body[:300]),
            slot="gql-suggest", title="GraphQL field suggestion leaks schema",
        )]


def _peer_der(host: str, port: int, timeout: float = 6.0) -> bytes:
    """The leaf certificate in DER form, fetched without verification."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls_sock:
            der = tls_sock.getpeercert(binary_form=True)
    if not der:
        raise ValueError("server presented no certificate")
    return der


@register
class WeakCertificateKeyCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TLS-006", name="Weak certificate key or signature", severity=Severity.MEDIUM,
        summary=("The leaf certificate uses a key or signature algorithm that is no "
                 "longer considered safe: RSA below 2048 bits, an EC key below 256 "
                 "bits, or a SHA-1/MD5 signature. Such certificates are forgeable or "
                 "rejected by modern clients."),
        remediation=("Reissue the certificate with an RSA key of at least 2048 bits "
                     "(3072 preferred) or an EC P-256 key, signed with SHA-256 or better."),
        cwe=("CWE-326", "CWE-327"), owasp=("A02:2021",), tags=("tls", "crypto"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.scheme != "https":
            return []
        try:
            import asyncio
            import functools

            der = await asyncio.get_running_loop().run_in_executor(
                None, functools.partial(_peer_der, subject.host, subject.port))
        except Exception:  # noqa: S110 - a refused socket is not evidence
            return []
        try:
            from cryptography import x509
        except ModuleNotFoundError:  # pragma: no cover - optional dependency
            return []
        try:
            cert = x509.load_der_x509_certificate(der)
            public_key = cert.public_key()
        except Exception:  # noqa: S110 - an unparsable certificate is reported elsewhere
            return []
        bits = getattr(public_key, "key_size", None)
        key_type = type(public_key).__name__
        sig_hash = getattr(cert.signature_hash_algorithm, "name", "") or ""
        if not cert_key_is_weak(bits, sig_hash, key_type):
            return []
        return [self.finding(
            url=subject.origin,
            summary=f"Certificate key is {key_type}/{bits} signed with {sig_hash or 'unknown'}.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(note=f"key={key_type}/{bits} signature_hash={sig_hash}"),
            slot="weak-cert-key",
            title="Weak certificate key or signature",
        )]
