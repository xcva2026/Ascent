"""Wave 5: deserialisation fingerprints, upload surfaces, TE/CL ambiguity.

Three things a reviewer can act on from one response, with no exploitation:

* a serialised object marker in a parameter or response body (Java rO0AB, PHP
  O:8:, Python pickle) - it tells you where the deserialisation boundary is;
* a file input that accepts executables or has no accept filter;
* Transfer-Encoding together with Content-Length, the shape request smuggling
  probes look for.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_SERIAL = (
    ("Java serialized", re.compile(r"rO0AB[A-Za-z0-9+/=]{8,}")),
    ("PHP serialized", re.compile(r'O:\d+:"[A-Za-z_\\]+":\d+:\{')),
    ("Python pickle", re.compile(r"gASV[A-Za-z0-9+/=]{8,}")),
    ("Ruby Marshal", re.compile(r"BAhb[A-Za-z0-9+/=]{8,}")),
)
_DANGEROUS_ACCEPT = re.compile(r"(\.php|\.jsp|\.asp|\.exe|\.sh|\.py|\*)", re.I)


@register
class DeserializationFingerprintCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-DES-001", name="Serialised object passed to the application",
        severity=Severity.MEDIUM,
        summary=("A response or a reflected parameter contains a serialised object "
                 "signature. That means user-controlled bytes reach a deserialiser; "
                 "whether it is exploitable depends on the gadget chain, but the "
                 "boundary itself is worth knowing."),
        remediation=("Do not accept serialised objects from clients. Use signed, schema-"
                     "validated JSON, and never deserialise untrusted input."),
        cwe=("CWE-502",), owasp=("A08:2021",), tags=("injection", "deserialization"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        haystack = (subject.url + "\n" + subject.text[:200_000])
        for label, pattern in _SERIAL:
            match = pattern.search(haystack)
            if not match:
                continue
            return [self.finding(
                url=subject.url,
                summary=label + " marker found: " + match.group(0)[:40],
                confidence=Confidence.FIRM,
                evidence=Evidence(matched=(match.group(0)[:80],), note=label),
                slot="serial:" + label, title="Serialised object in the response",
            )]
        return []


@register
class UploadSurfaceCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-UPL-001", name="Upload accepts executable file types", severity=Severity.MEDIUM,
        summary=("A form has a file input whose accept list includes server-side scripts or "
                 "a wildcard. Even with validation server-side, this advertises where to try."),
        remediation="Restrict accept to the media types you serve, validate on the server, "
                    "store uploads outside the web root, and serve them with a fixed "
                    "Content-Type.",
        cwe=("CWE-434",), owasp=("A04:2021",), tags=("upload", "forms"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        for form in subject.forms:
            for field in form.fields:
                if (field.type or "").lower() != "file":
                    continue
                accept = getattr(field, "accept", "") or ""
                if not accept:
                    # No accept attribute is the default state of most upload
                    # forms. Reporting it said "accepts scripts" about a form
                    # that never claimed to, which is how this check used to fire
                    # on every file input on the internet.
                    continue
                if not _DANGEROUS_ACCEPT.search(accept):
                    continue
                return [self.finding(
                    url=subject.url,
                    summary="File input with accept=" + (accept or "(none)"),
                    confidence=Confidence.FIRM,
                    evidence=Evidence(matched=(form.action[:120], accept or "(no accept)")),
                    slot="upload:" + (accept or "none"), title="File upload accepts scripts",
                )]
        return []


@register
class SmugglingShapeCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-HDR-024", name="Transfer-Encoding sent with Content-Length",
        severity=Severity.LOW,
        summary=("The response carries both Transfer-Encoding and Content-Length. Proxies "
                 "disagree about which one wins, which is the shape request smuggling and "
                 "response splitting probes look for."),
        remediation="Let the server emit exactly one framing header per response.",
        cwe=("CWE-444",), owasp=("A05:2021",), tags=("headers", "smuggling"), cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        te = subject.snapshot.header("transfer-encoding")
        cl = subject.snapshot.header("content-length")
        if not te or not cl:
            return []
        return [self.finding(
            url=subject.url,
            summary="Transfer-Encoding: " + te + " together with Content-Length: " + cl,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(response="Transfer-Encoding: " + te + "\nContent-Length: " + cl),
            slot="te-cl", title="TE and CL on the same response",
        )]
