"""Fix-first ranking: which findings to open first, and why.

A severity count answers "how bad is this target". It does not answer the
question the person on the other end actually asks first: *what do I fix now*.
The ranking here combines four things the scanner already measured - severity,
confidence, proof tier, and whether the weakness class is one attackers
routinely exploit - into one 0-100 priority with a readable reason. Nothing is
invented: every input is a field the finding already carries, and the reason
names them, so a reviewer can disagree with the order instead of guessing at it.

The scoring is deliberately simple arithmetic, published like the posture
weights: a ranking that cannot be recomputed by hand is a ranking nobody trusts.
"""

from __future__ import annotations

from typing import Any, Iterable

from lowhunt.models import Confidence, Finding, Severity
from lowhunt.proof import PROOF_ORDER, Proof, classify

#: Base points per severity - the ceiling before the multipliers.
SEVERITY_BASE = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 30.0,
    Severity.MEDIUM: 18.0,
    Severity.LOW: 8.0,
    Severity.INFO: 2.0,
}

#: Confidence multiplier: a guess is worth less than a proof.
CONFIDENCE_FACTOR = {
    Confidence.CONFIRMED: 1.20,
    Confidence.FIRM: 1.00,
    Confidence.TENTATIVE: 0.60,
}

#: Proof multiplier on top of confidence: a marker match is not a demonstration.
PROOF_FACTOR = {
    Proof.CONFIRMED: 1.15,
    Proof.DIFFERENTIAL: 1.00,
    Proof.FINGERPRINT: 0.75,
}

#: CWEs that map to weaknesses with ready-made public exploit patterns. A
#: finding here jumps the queue: it is the "known exploited class" bump, the
#: same idea flawforge applies with CISA KEV, simplified to what the scanner
#: can know without a feed.
EXPLOITED_CWES = frozenset({
    "CWE-78",    # OS command injection
    "CWE-89",    # SQL injection
    "CWE-79",    # XSS
    "CWE-94",    # code injection
    "CWE-502",   # deserialization
    "CWE-639",   # IDOR
    "CWE-798",   # hard-coded credentials
    "CWE-918",   # SSRF
    "CWE-22",    # path traversal
    "CWE-306",   # missing authentication
    "CWE-862",   # missing authorization
    "CWE-284",   # improper access control
})

EXPLOIT_BONUS = 10.0
_CEILING = 100.0


def score(finding: Finding) -> tuple[float, str]:
    """(0-100 priority, reason) for one finding."""
    base = SEVERITY_BASE.get(finding.severity, SEVERITY_BASE[Severity.INFO])
    confidence_factor = CONFIDENCE_FACTOR.get(finding.confidence, 1.0)
    proof = classify(finding)
    proof_factor = PROOF_FACTOR.get(proof, 1.0)
    reasons = [
        f"severity {finding.severity.label.lower()}",
        f"confidence {finding.confidence.label.lower()}",
        f"proof {proof.value}",
    ]
    exploited = bool(EXPLOITED_CWES & set(finding.cwe or ()))
    if exploited:
        reasons.append("readily exploited class")
    value = base * confidence_factor * proof_factor
    if exploited:
        value += EXPLOIT_BONUS
    return min(_CEILING, round(value, 1)), "; ".join(reasons)


def rank(findings: Iterable[Finding]) -> list[dict[str, Any]]:
    """Findings sorted by priority, strongest first; each with its reason."""
    items: list[dict[str, Any]] = []
    for finding in findings or ():
        value, reason = score(finding)
        items.append({
            "id": finding.fingerprint,
            "check": finding.check_id,
            "title": finding.title,
            "severity": finding.severity.label,
            "url": finding.url,
            "priority": value,
            "why": reason,
        })
    items.sort(key=lambda item: (-item["priority"], item["check"], item["url"]))
    return items


def fix_first(findings: Iterable[Finding], limit: int = 10) -> list[dict[str, Any]]:
    """The top of the ranked list - what the report's "fix first" block shows."""
    return rank(findings)[: max(0, limit)]


__all__ = ["EXPLOITED_CWES", "fix_first", "rank", "score"]
