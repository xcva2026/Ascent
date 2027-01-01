"""Hard-coded credentials in delivered content.

This is the one check where the payload is already in the page: a key committed
into a bundle or pasted into an inline script ships to every visitor. Detection
is prefix-based on purpose - AWS, Stripe live, Slack, GitHub, Google, Twilio and
PEM blocks all have unmistakable prefixes, so a finding is a fact rather than a
heuristic.

Evidence goes through the same redaction layer as every other finding, so the
report shows enough to confirm the type without becoming a second leak.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import excerpt_around

#: vendor-documented sample keys and obvious placeholders. A docs page that
#: quotes AWS's own example key must not become a HIGH finding.
PLACEHOLDERS: tuple[str, ...] = (
    "akiaiosfodnn7example",
    "akiaiosefodnn7example",
    "akiaiosfodnn7examplekey",
    "your_key", "your-key", "yourkey", "your_secret", "yourapikey",
    "example", "sample", "dummy", "placeholder", "redacted", "changeme",
    "xxxx", "0000",
)


def _entropy(text: str) -> float:
    """Shannon entropy per character; real keys sit well above placeholder text."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    return -sum((n / total) * __import__("math").log2(n / total) for n in counts.values())


def _is_placeholder(token: str) -> bool:
    lowered = token.lower()
    return any(marker in lowered for marker in PLACEHOLDERS)


PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("private-key", "PEM private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("aws-access-key", "AWS access key id", r"\bAKIA[0-9A-Z]{16}\b"),
    ("stripe-live", "Stripe live secret key", r"\bsk_live_[0-9A-Za-z]{24,}"),
    ("slack-token", "Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    ("github-token", "GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("twilio-key", "Twilio API key", r"\bSK[0-9a-fA-F]{32}\b"),
    ("npm-token", "npm access token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("pypi-token", "PyPI upload token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}\b"),
    ("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ("mailgun-key", "Mailgun API key", r"\bkey-[0-9a-zA-Z]{32}\b"),
    ("azure-storage", "Azure storage account key",
     r"AccountKey=[A-Za-z0-9+/=]{60,}"),
)


@register
class HardcodedSecretCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SEC-001",
        name="Hard-coded credential in delivered content",
        severity=Severity.HIGH,
        summary=(
            "The page or one of its inline scripts contains a credential with a "
            "vendor-specific prefix (AWS, Stripe live, Slack, GitHub, Google, "
            "Twilio) or a PEM private key. Whatever the front end can read, every "
            "visitor can read."
        ),
        remediation=(
            "Revoke and rotate the key, then move the call server-side behind a "
            "proxy. Add a secret scanner to CI so the next one never merges."
        ),
        cwe=("CWE-798", "CWE-540"),
        owasp=("A02:2021", "A05:2021"),
        tags=("secrets", "exposure", "javascript"),
        cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        haystack = "\n".join([subject.text[:400_000], *subject.inline_js])
        findings: list[Finding] = []
        seen: set[str] = set()
        for slot, label, pattern in PATTERNS:
            if slot in seen:
                continue
            match = re.search(pattern, haystack)
            if not match:
                continue
            token = match.group(0)
            if _is_placeholder(token):
                continue
            # PEM blocks are structural; opaque keys must look random to count
            if slot != "private-key" and _entropy(token) < 3.2:
                continue
            seen.add(slot)
            masked = token[:4] + "*" * 8 + " (" + str(len(token)) + " chars)"
            findings.append(self.finding(
                url=subject.url,
                summary=(
                    "A " + label + " is present in content served to the browser: "
                    + masked + "."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=subject.snapshot.request.render(),
                    response=excerpt_around(haystack, token, 60) or masked,
                    matched=(masked,),
                    note="prefix-based match; evidence masked by the redaction layer",
                ),
                slot="secret:" + slot,
                title="Hard-coded " + label + " in page content",
            ))
        return findings


__all__ = ["HardcodedSecretCheck", "PATTERNS"]
