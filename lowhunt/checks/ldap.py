"""LDAP injection, told by the directory library complaining.

A filter is built by string concatenation, so a value containing *) closes the
filter and opens a new condition. The two results look different: either the
search returns more rows than asked for, or the library raises on the malformed
filter. This check reports the second, because the error names the library and
the baseline does not contain it.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import deliver, page_budget, quote_of, slots
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Directory-library failures that only appear once the filter was malformed.
LDAP_ERRORS: tuple[tuple[str, str], ...] = (
    ("Java NamingException", r"javax\.naming[.\w]*|NamingException"),
    ("LDAPException", r"LDAPException|LDAPError"),
    ("LDAP result code", r"\[LDAP: error code \d+"),
    ("invalid DN syntax", r"invalid (?:DN|filter|search filter)"),
    ("ldap_search", r"ldap_(?:search|bind|errno)"),
    ("python-ldap", r"ldap\.LDAP[A-Za-z]*Error"),
)

#: Filter-breaking payloads: close the condition, then assert one that is true.
PAYLOADS = (
    "*)(uid=*",
    ")(|(cn=*",
    "*))%00",
)


def signature(body: str) -> tuple[str, str] | None:
    for label, pattern in LDAP_ERRORS:
        match = re.search(pattern, body)
        if match:
            return label, match.group(0)[:120]
    return None


@register
class LdapInjectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-LDAP-001",
        name="LDAP filter injection",
        severity=Severity.HIGH,
        summary=(
            "A parameter is concatenated into an LDAP filter. A value containing *) "
            "closes the current condition and the directory library errors on the "
            "result, which the baseline response does not contain. The same "
            "concatenation lets a wildcard turn an authentication check into a "
            "match-everything filter."
        ),
        remediation=(
            "Escape the filter metacharacters (RFC 4515) and build filters with the "
            "library API rather than string concatenation. Validate the value against "
            "the character class the field allows before it reaches the directory."
        ),
        cwe=("CWE-90",),
        owasp=("A03:2021",),
        tags=("ldap", "injection", "server-side"),
        cost=8,
    )

    MAX_PARAMS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        if not subject.snapshot.is_text:
            return []
        targets = slots(subject, max_params=self.MAX_PARAMS)
        if not targets:
            return []
        baseline = subject.snapshot.text(60_000)
        if signature(baseline):
            return []                     # already broken before we arrived
        budget = page_budget(ctx, "ldap", subject.url, 2)
        findings: list[Finding] = []

        for slot in targets:
            if not budget.take():
                break
            for payload in PAYLOADS:
                if ctx.budget_left <= 2:
                    return findings
                endpoint, kwargs = deliver(slot, payload, subject.url)
                endpoint = urljoin(subject.url, endpoint)
                try:
                    snap = await ctx.request(slot.method, endpoint,
                                             cache=False, **kwargs)
                except Exception:  # noqa: S110 - one broken slot must not stop us
                    continue
                if snap is None or snap.error or not snap.is_text:
                    continue
                body = snap.text(60_000)
                found = signature(body)
                if not found:
                    continue
                label, matched = found
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter " + slot.name + " reaches an LDAP filter: a value "
                        "that closes the condition made the directory library fail "
                        "(" + label + ")."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, matched) or matched,
                        matched=(matched,),
                        note=label + " appeared only after the filter payload",
                    ),
                    slot="ldap:" + slot.name,
                    title="LDAP injection in " + slot.name,
                    payload=payload,
                    location=slot.location,
                ))
                break
        return findings

