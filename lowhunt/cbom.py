"""Cryptographic Bill of Materials (CycloneDX CBOM-lite) from a live TLS probe.

Post-quantum migration starts with knowing what cryptography a service actually
uses. This module reuses the scanner's raw TLS handshake and certificate parser
to emit a CycloneDX 1.6 CBOM document: protocol version, negotiated cipher,
certificate, public-key algorithm and signature algorithm, plus a posture block
flagging deprecated / weak primitives and giving remediation text.

No new dependency is required: ``cryptography`` is optional and, when absent,
the CBOM simply reports the handshake facts and notes the missing parser.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import ssl
import uuid
from typing import Any
from urllib.parse import urlsplit

from lowhunt import __version__
from lowhunt.checks.tls import handshake, key_size, parse_certificate

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "IDEA", "SEED")
WEAK_SIGNATURE_TOKENS = ("md5", "sha1")
MIN_RSA_BITS = 2048
MIN_EC_BITS = 224
MIN_CIPHER_BITS = 128


def _parse_target(raw: str) -> tuple[str, int]:
    text = (raw or "").strip()
    if "://" in text:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
    elif ":" in text and not text.startswith("["):
        host, _, tail = text.rpartition(":")
        port = int(tail)
    else:
        host, port = text.strip("[]"), 443
    if not host:
        raise ValueError("cbom needs a host or URL")
    return host, port


def posture_facts(
    protocol: str,
    cipher_name: str,
    cipher_bits: int,
    cert: Any = None,
    pub_kind: str = "",
    pub_bits: int = 0,
    sig_alg: str = "",
) -> list[dict[str, str]]:
    """Evaluate the cryptographic primitives; pure function, easily tested."""
    problems: list[dict[str, str]] = []
    proto = (protocol or "").lower()
    if proto in ("tlsv1", "tlsv1.0", "sslv3", "sslv2"):
        problems.append({
            "id": "CBOM-PROTO-LEGACY",
            "severity": "high",
            "target": protocol or "unknown",
            "description": "Legacy TLS/SSL protocol negotiated.",
            "remediation": "Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or 1.3.",
        })
    elif proto == "tlsv1.1":
        problems.append({
            "id": "CBOM-PROTO-LEGACY",
            "severity": "medium",
            "target": protocol,
            "description": "TLS 1.1 is deprecated.",
            "remediation": "Require TLS 1.2 or 1.3.",
        })

    upper = (cipher_name or "").upper()
    if any(token in upper for token in WEAK_CIPHER_TOKENS):
        problems.append({
            "id": "CBOM-CIPHER-WEAK",
            "severity": "high",
            "target": cipher_name,
            "description": "Weak or deprecated cipher suite in use.",
            "remediation": "Allow only AEAD suites (AES-GCM / ChaCha20-Poly1305).",
        })
    elif cipher_bits and cipher_bits < MIN_CIPHER_BITS:
        problems.append({
            "id": "CBOM-CIPHER-SHORT",
            "severity": "medium",
            "target": f"{cipher_name} ({cipher_bits} bits)",
            "description": "Negotiated cipher has fewer than 128 effective bits.",
            "remediation": "Move to 128-bit or stronger AEAD suites.",
        })

    kind = (pub_kind or "").upper()
    if kind == "RSA" and pub_bits and pub_bits < MIN_RSA_BITS:
        problems.append({
            "id": "CBOM-KEY-SHORT",
            "severity": "high",
            "target": f"RSA-{pub_bits}",
            "description": "RSA public key below 2048 bits.",
            "remediation": "Issue a 2048-bit or larger RSA key, or use ECDSA P-256+.",
        })
    elif kind == "DSA":
        problems.append({
            "id": "CBOM-KEY-DSA",
            "severity": "medium",
            "target": f"DSA-{pub_bits}",
            "description": "DSA certificate key is deprecated in modern TLS stacks.",
            "remediation": "Replace with ECDSA or RSA 2048+.",
        })
    elif kind == "EC" and pub_bits and pub_bits < MIN_EC_BITS:
        problems.append({
            "id": "CBOM-KEY-SHORT",
            "severity": "high",
            "target": f"EC-{pub_bits}",
            "description": "Elliptic-curve key below 224 bits.",
            "remediation": "Use P-256 / P-384 or Ed25519.",
        })

    sig = (sig_alg or "").lower()
    if any(token in sig for token in WEAK_SIGNATURE_TOKENS):
        problems.append({
            "id": "CBOM-SIG-WEAK",
            "severity": "high",
            "target": sig_alg,
            "description": "Certificate signature uses a deprecated hash.",
            "remediation": "Reissue the certificate with SHA-256 or SHA-384.",
        })

    if cert is not None:
        now = dt.datetime.now(dt.timezone.utc)
        try:
            naive = (cert.not_valid_after_utc
                     if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after)
            if naive.tzinfo is None:
                naive = naive.replace(tzinfo=dt.timezone.utc)
            if naive <= now:
                problems.append({
                    "id": "CBOM-CERT-EXPIRED",
                    "severity": "medium",
                    "target": naive.isoformat(),
                    "description": "Certificate has expired.",
                    "remediation": "Automate renewal and monitor expiry.",
                })
        except Exception:  # noqa: S110 - malformed cert dates are reported elsewhere
            pass
    return problems


def build_cbom(
    host: str,
    port: int,
    facts: Any,
    *,
    problems: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Assemble a CycloneDX 1.6 CBOM document from handshake facts."""
    cert = parse_certificate(facts.certificate_der)
    pub_kind, pub_bits = key_size(cert) if cert is not None else ("", 0)
    sig_alg = ""
    subject = ""
    issuer = ""
    not_before = ""
    not_after = ""
    if cert is not None:
        try:
            sig_alg = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
        except Exception:  # noqa: S110
            pass
        try:
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            not_before = (getattr(cert, "not_valid_before_utc", None)
                          or cert.not_valid_before).isoformat()
            not_after = (getattr(cert, "not_valid_after_utc", None)
                         or cert.not_valid_after).isoformat()
        except Exception:  # noqa: S110
            pass

    flagged = posture_facts(
        facts.protocol, facts.cipher_name, facts.cipher_bits, cert,
        pub_kind, pub_bits, sig_alg,
    )
    if problems:
        flagged.extend(problems)

    components: list[dict[str, Any]] = []
    refs: list[str] = []
    service_ref = f"service:{host}:{port}"

    if facts.protocol:
        version = facts.protocol.replace("TLSv", "").replace("SSLv", "")
        ref = f"protocol:{facts.protocol}"
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": facts.protocol,
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {"type": "tls", "version": version},
            },
        })
        refs.append(ref)

    if facts.cipher_name:
        ref = "cipher:" + hashlib.sha1(facts.cipher_name.encode()).hexdigest()[:12]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": facts.cipher_name,
            "description": f"Negotiated cipher suite ({facts.cipher_bits} bits)",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "key-agreement",
                    "parameterSetIdentifier": str(facts.cipher_bits or "unknown"),
                },
            },
        })
        refs.append(ref)

    if pub_kind and pub_kind != "unknown":
        name = f"{pub_kind}-{pub_bits}" if pub_bits else pub_kind
        ref = "algorithm:" + name
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "signature",
                    "parameterSetIdentifier": str(pub_bits or "unknown"),
                },
            },
        })
        refs.append(ref)

    if cert is not None:
        ref = "certificate:" + hashlib.sha1(facts.certificate_der).hexdigest()[:16]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": subject or f"certificate {host}:{port}",
            "cryptoProperties": {
                "assetType": "certificate",
                "certificateProperties": {
                    "subjectName": subject,
                    "issuerName": issuer,
                    "notValidBefore": not_before,
                    "notValidAfter": not_after,
                    "signatureAlgorithm": sig_alg,
                    "publicKeyAlgorithm": pub_kind,
                    "publicKeyBits": pub_bits,
                },
            },
        })
        refs.append(ref)

    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "Ascent-b3", "name": "lowhunt", "version": __version__}],
            "component": {
                "type": "application",
                "bom-ref": service_ref,
                "name": f"{host}:{port}",
            },
        },
        "components": components,
        "dependencies": [
            {"ref": service_ref, "dependsOn": refs},
        ],
        "compositions": [{
            "aggregate": "complete",
            "assemblies": [service_ref],
            "dependencies": refs,
        }],
        "annotations": [{
            "bom-ref": "annotation:posture",
            "subjects": refs or [service_ref],
            "annotator": {"individual": {"name": "lowhunt cbom"}},
            "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "text": json.dumps({"weaknesses": flagged}, ensure_ascii=False),
        }],
        "posture": {
            "host": host,
            "port": port,
            "protocol": facts.protocol,
            "cipher": facts.cipher_name,
            "cipher_bits": facts.cipher_bits,
            "public_key": f"{pub_kind}-{pub_bits}" if pub_kind else "",
            "signature_hash": sig_alg,
            "certificate_subject": subject,
            "certificate_issuer": issuer,
            "certificate_not_after": not_after,
            "handshake_error": facts.verify_error,
            "weaknesses": flagged,
        },
    }
    return doc


async def collect_async(target: str, *, timeout: float = 8.0) -> dict[str, Any]:
    host, port = _parse_target(target)
    facts = await handshake(host, port, timeout=timeout)
    problems: list[dict[str, str]] = []
    if facts.verify_error:
        problems.append({
            "id": "CBOM-HANDSHAKE",
            "severity": "info",
            "target": f"{host}:{port}",
            "description": f"TLS handshake failed: {facts.verify_error}",
            "remediation": "Check reachability and TLS configuration.",
        })
    legacy = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}
    results = await asyncio.gather(
        *(handshake(host, port, minimum=v, timeout=timeout) for v in legacy.values()),
        return_exceptions=True,
    )
    for label, result in zip(legacy, results):
        if isinstance(result, type(facts)) and not result.verify_error and result.protocol == label:
            problems.append({
                "id": "CBOM-PROTO-LEGACY",
                "severity": "high" if label == "TLSv1.0" else "medium",
                "target": label,
                "description": f"Server still accepts {label}.",
                "remediation": "Disable legacy TLS versions.",
            })
    return build_cbom(host, port, facts, problems=problems)


def collect(target: str, *, timeout: float = 8.0) -> dict[str, Any]:
    return asyncio.run(collect_async(target, timeout=timeout))


def render_markdown(doc: dict[str, Any]) -> str:
    posture = doc.get("posture", {})
    weaknesses = posture.get("weaknesses") or []
    lines = [
        "# Cryptographic Bill of Materials",
        "",
        f"Target: **{posture.get('host')}:{posture.get('port')}** · "
        f"Protocol: **{posture.get('protocol') or '-'}** · "
        f"Cipher: **{posture.get('cipher') or '-'}** "
        f"({posture.get('cipher_bits') or 0} bits)",
        "",
        f"Public key: **{posture.get('public_key') or '-'}** · "
        f"Signature hash: **{posture.get('signature_hash') or '-'}**",
        f"Certificate: `{posture.get('certificate_subject') or '-'}` "
        f"(expires {posture.get('certificate_not_after') or '-'})",
        "",
        f"## Posture ({len(weaknesses)} item(s))",
        "",
    ]
    if weaknesses:
        for w in weaknesses:
            lines.append(f"- **[{w['severity'].upper()}] {w['id']}**: "
                         f"{w['description']} (`{w['target']}`) → {w['remediation']}")
    else:
        lines.append("_No deprecated primitives detected in this handshake._")
    lines.append("")
    lines.append(f"Format: CycloneDX {doc.get('specVersion', '1.6')} · "
                 f"CBOM components: {len(doc.get('components', []))}")
    return "\n".join(lines)


__all__ = [
    "WEAK_CIPHER_TOKENS",
    "WEAK_SIGNATURE_TOKENS",
    "build_cbom",
    "collect",
    "collect_async",
    "posture_facts",
    "render_markdown",
]
