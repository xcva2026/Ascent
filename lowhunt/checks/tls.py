"""TLS posture: certificate validity, chain trust, protocol floor, cipher floor.

Implemented with a raw handshake rather than the HTTP client, because the
interesting facts (protocol version, cipher, certificate) live below HTTP and are
invisible once a response object exists.

The `run` method is an orchestrator; each conclusion lives in its own method that
returns findings and nothing else. That split is not cosmetic: certificate
parsing, trust-chain validation, protocol probing and cipher strength fail
independently, and a single 130-line function made it impossible to test one
without the others.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import ssl
from dataclasses import dataclass
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

try:  # certificate parsing is optional at import time
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
    _HAS_CRYPTO = True
except Exception:  # noqa: S110 - degrade to protocol/cipher checks only
    _HAS_CRYPTO = False


@dataclass(slots=True)
class TlsFacts:
    certificate_der: bytes = b""
    protocol: str = ""
    cipher_name: str = ""
    cipher_bits: int = 0
    verify_error: str = ""
    #: True when the failure was a timeout or a dropped connection rather than a
    #: TLS verdict. A timeout is not evidence about a certificate, and reporting it
    #: as one turned a self-signed host into "handshake failed: TimeoutError".
    transient: bool = False


# --------------------------------------------------------------------------- #
# handshake primitives
# --------------------------------------------------------------------------- #


async def handshake(
    host: str,
    port: int,
    *,
    minimum: "ssl.TLSVersion | None" = None,
    verify: bool = False,
    timeout: float = 8.0,
) -> TlsFacts:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if minimum is not None:
        context.minimum_version = minimum
        try:
            context.set_ciphers("DEFAULT@SECLEVEL=0")
        except ssl.SSLError:
            pass
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context, server_hostname=host),
            timeout=timeout,
        )
    except (asyncio.TimeoutError, TimeoutError) as exc:
        return TlsFacts(verify_error=f"{type(exc).__name__}: {exc}", transient=True)
    except (ssl.SSLError, OSError) as exc:
        return TlsFacts(verify_error=f"{type(exc).__name__}: {exc}")

    facts = TlsFacts()
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is not None:
            facts.protocol = ssl_object.version() or ""
            cipher = ssl_object.cipher()
            if cipher:
                facts.cipher_name = cipher[0]
                facts.cipher_bits = int(cipher[2] or 0)
            der = ssl_object.getpeercert(binary_form=True)
            if der:
                facts.certificate_der = der
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # noqa: S110 - teardown must not mask the handshake result
            pass
    return facts


def parse_certificate(der: bytes):
    if not _HAS_CRYPTO or not der:
        return None
    try:
        return x509.load_der_x509_certificate(der)
    except Exception:  # noqa: S110 - a malformed cert is reported by the trust check
        return None


def key_size(cert) -> tuple[str, int]:
    try:
        pub = cert.public_key()
    except Exception:  # noqa: S110 - unsupported key type is not itself a finding
        return ("unknown", 0)
    if isinstance(pub, rsa.RSAPublicKey):
        return ("RSA", pub.key_size)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return ("EC", pub.key_size)
    if isinstance(pub, dsa.DSAPublicKey):
        return ("DSA", pub.key_size)
    if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return ("EdDSA", 256)
    return ("unknown", 0)


async def probe(host: str, port: int) -> tuple[TlsFacts, list[str]]:
    """Base handshake plus legacy-protocol probes, in parallel."""
    base = await handshake(host, port)
    if base.verify_error:
        return base, [f"handshake failed: {base.verify_error}"]

    legacy = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}
    results = await asyncio.gather(
        *(handshake(host, port, minimum=version) for version in legacy.values()),
        return_exceptions=True,
    )
    problems = [
        f"{label} is accepted"
        for label, result in zip(legacy, results)
        if isinstance(result, TlsFacts) and not result.verify_error and result.protocol == label
    ]
    return base, problems


# --------------------------------------------------------------------------- #
# check
# --------------------------------------------------------------------------- #


@register
class TlsCertificateCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TLS-001",
        name="TLS certificate problem",
        severity=Severity.LOW,
        summary=(
            "The certificate is expired, self-signed, weak-keyed, or the chain does "
            "not validate against the system trust store. Browsers show an "
            "interstitial that trained users click through, and every client that "
            "does not pin is exposed to interception."
        ),
        remediation=(
            "Automate renewal (ACME) and monitor expiry 30 days ahead. Never ship a "
            "self-signed certificate to production users; if an internal CA is "
            "required, distribute the root to clients explicitly."
        ),
        cwe=("CWE-295", "CWE-298"),
        owasp=("A02:2021",),
        tags=("tls", "transport"),
        cost=3,
    )

    EXPIRY_WARN_DAYS = 30
    WEAK_RSA_BITS = 2048
    WEAK_EC_BITS = 256
    WEAK_CIPHER_BITS = 128

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.scheme != "https":
            return []
        port = subject.port if subject.port not in (80, 443) else 443

        try:
            base, problems = await probe(subject.host, port)
        except Exception:  # noqa: S110 - a broken TLS stack is not a finding
            return []

        if base.verify_error:
            if base.transient:
                # One dropped connection says nothing about the certificate. The
                # other branches still run when a handshake does succeed.
                return []
            return [self.finding(
                url=subject.origin,
                summary=f"TLS handshake to {subject.host}:{port} failed: {base.verify_error}",
                severity=Severity.INFO,
                confidence=Confidence.TENTATIVE,
                evidence=Evidence(note=base.verify_error),
                slot="tls-handshake",
            )]

        findings: list[Finding] = []
        cert = parse_certificate(base.certificate_der)
        if cert is not None:
            findings.extend(self._certificate_findings(subject, cert))
        findings.extend(await self._trust_findings(subject, port))
        findings.extend(self._protocol_findings(subject, problems))
        findings.extend(self._cipher_findings(subject, base))
        return findings

    # -- certificate content ----------------------------------------------- #

    def _certificate_findings(self, subject: Target, cert) -> list[Finding]:
        now = dt.datetime.now(dt.timezone.utc)
        not_after = getattr(cert, "not_valid_after_utc", None) or (
            cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        )
        days_left = (not_after - now).days
        findings: list[Finding] = []

        if not_after < now:
            findings.append(self.finding(
                url=subject.origin,
                summary=f"The certificate expired {abs(days_left)} day(s) ago.",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    matched=(f"notAfter={not_after.isoformat()}",),
                    note=f"Subject: {cert.subject.rfc4514_string()}",
                ),
                slot="tls-expired",
            ))
        elif days_left <= self.EXPIRY_WARN_DAYS:
            findings.append(self.finding(
                url=subject.origin,
                summary=f"The certificate expires in {days_left} day(s).",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(matched=(f"notAfter={not_after.isoformat()}",)),
                slot="tls-expiring",
            ))

        if cert.subject == cert.issuer:
            findings.append(self.finding(
                url=subject.origin,
                summary="The certificate is self-signed.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    matched=(cert.subject.rfc4514_string(),),
                    note="issuer == subject, so no third party vouches for this key.",
                ),
                slot="tls-selfsigned",
            ))

        kind, bits = key_size(cert)
        if kind in ("RSA", "DSA") and 0 < bits < self.WEAK_RSA_BITS:
            findings.append(self._weak_key(subject, kind, bits))
        elif kind == "EC" and 0 < bits < self.WEAK_EC_BITS:
            findings.append(self._weak_key(subject, kind, bits))
        return findings

    def _weak_key(self, subject: Target, kind: str, bits: int) -> Finding:
        return self.finding(
            url=subject.origin,
            summary=f"The certificate uses a {bits}-bit {kind} key.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(matched=(f"{kind} {bits}",)),
            slot="tls-weakkey",
        )

    # -- chain trust -------------------------------------------------------- #

    async def _trust_findings(self, subject: Target, port: int) -> list[Finding]:
        verify_error = await self._verify_chain(subject.host, port)
        if not verify_error:
            return []
        return [self.finding(
            url=subject.origin,
            summary=(
                "Certificate verification against the system trust store failed: "
                f"{verify_error}"
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(matched=(verify_error,)),
            slot="tls-untrusted",
            title="Certificate is not trusted by standard clients",
        )]

    @staticmethod
    async def _verify_chain(host: str, port: int) -> str:
        """Return the verification error message, or '' when the chain is good."""
        context = ssl.create_default_context()
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context, server_hostname=host),
                timeout=8.0,
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: S110 - verification result already captured
                pass
        except ssl.SSLCertVerificationError as exc:
            return exc.verify_message or str(exc)
        except (ssl.SSLError, OSError, asyncio.TimeoutError):
            # A timeout or a reset is not a trust verdict; stay silent rather than
            # reporting "verification failed: timed out".
            return ""
        return ""

    # -- protocol and cipher ------------------------------------------------ #

    def _protocol_findings(self, subject: Target, problems: list[str]) -> list[Finding]:
        legacy = [p for p in problems if p.startswith("TLSv1.")]
        if not legacy:
            return []
        return [self.finding(
            url=subject.origin,
            summary="Deprecated TLS versions are accepted: " + ", ".join(legacy) + ".",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                matched=tuple(legacy),
                note="TLS 1.0 and 1.1 are deprecated by RFC 8996.",
            ),
            slot="tls-legacy-protocol",
        )]

    def _cipher_findings(self, subject: Target, base: TlsFacts) -> list[Finding]:
        if not base.cipher_bits or base.cipher_bits >= self.WEAK_CIPHER_BITS:
            return []
        return [self.finding(
            url=subject.origin,
            summary=f"Negotiated cipher is weak: {base.cipher_name} ({base.cipher_bits} bits).",
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(matched=(base.cipher_name,)),
            slot="tls-weak-cipher",
        )]


# --------------------------------------------------------------------------- #
# plaintext HTTP
# --------------------------------------------------------------------------- #


@register
class HttpsRedirectCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TLS-002",
        name="Plaintext HTTP not redirected to HTTPS",
        severity=Severity.MEDIUM,
        summary=(
            "The site answers on `http://` without redirecting to the HTTPS origin. "
            "Anything a visitor sends before following a link - credentials, session "
            "cookies, form posts - travels in clear text."
        ),
        remediation=(
            "Redirect every HTTP request to HTTPS with a 301 at the edge, before any "
            "application logic runs, and keep HSTS enabled so the redirect happens "
            "client-side too."
        ),
        cwe=("CWE-319", "CWE-311"),
        owasp=("A02:2021",),
        tags=("tls", "transport"),
        cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.scheme != "https" or subject.is_ip:
            return []
        http_url = f"http://{subject.host}/"
        snap = await ctx.transport.get(http_url, cache=False, follow=False)
        if snap is None or snap.error:
            return []

        if 300 <= snap.status < 400:
            location = (snap.location or "").lower()
            if location.startswith("https://"):
                return []
            return [self.finding(
                url=http_url,
                summary=f"HTTP is redirected, but not to HTTPS (`Location: {snap.location}`).",
                evidence=Evidence(
                    request=snap.request.render(),
                    response=snap.render_response(300),
                ),
                slot="http-redirect-wrong",
            )]

        if snap.status >= 400:
            return []
        return [self.finding(
            url=http_url,
            summary=(
                f"Plaintext HTTP is served directly (status {snap.status}), with no "
                "upgrade to HTTPS."
            ),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(400),
            ),
            slot="no-https-redirect",
        )]
