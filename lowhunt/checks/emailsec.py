"""Email authentication posture: SPF and DMARC.

Neither record is a web finding, but both decide whether an attacker can send
mail that *appears* to come from the target domain - and the phishing mail that
follows is delivered to the same users whose accounts this scan is protecting.
Missing DMARC is the single most exploited mail misconfiguration today, and it
is verifiable from public DNS alone.

Design constraints:

* DNS lookups are blocking, so they run through ``asyncio.to_thread``;
* a lookup failure is *not* evidence of absence, so an unreachable resolver
  produces no finding rather than a false "DMARC missing";
* the whole check is skipped for IP-address targets.
"""

from __future__ import annotations

import asyncio
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.dnsq import query_txt
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target
from lowhunt.utils import site_key

_SPF_VERSION = "v=spf1"


def _find_spf(records: list[str]) -> str | None:
    for record in records:
        if record.strip().lower().startswith(_SPF_VERSION):
            return record.strip()
    return None


def _find_dmarc(records: list[str]) -> str | None:
    for record in records:
        if record.strip().lower().startswith("v=dmarc1"):
            return record.strip()
    return None


@register
class EmailAuthenticationCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-EML-001",
        name="SPF or DMARC record missing",
        severity=Severity.LOW,
        summary=(
            "The domain publishes no SPF or no DMARC record. Without them a third "
            "party can send mail claiming to be `@this-domain` and receiving servers "
            "have no instruction to reject it - which is exactly what a credential "
            "phishing campaign needs to look legitimate."
        ),
        remediation=(
            "Publish `v=spf1` listing only the sending infrastructure, ending in "
            "`-all` once verified. Publish `_dmarc` with at least `v=DMARC1; p=none; "
            "rua=mailto:...`, watch the reports for a few weeks, then move to "
            "`p=quarantine` and finally `p=reject`."
        ),
        cwe=("CWE-290", "CWE-346"),
        tags=("email", "dns", "governance"),
        cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.is_ip:
            return []

        # SPF and DMARC are published on the *organisational* domain, not on the host
        # that happened to be scanned. A real run against www.cloudflare.com reported
        # "no SPF" because www.* carries no SPF record - the apex does. Query the
        # apex and say so in the finding.
        domain = site_key(subject.host) or subject.host
        spf_records: list[str]
        dmarc_records: list[str]
        try:
            spf_records, dmarc_records = await asyncio.gather(
                asyncio.to_thread(query_txt, domain, timeout=1.5),
                asyncio.to_thread(query_txt, f"_dmarc.{domain}", timeout=1.5),
            )
        except Exception:  # noqa: S110 - DNS is best effort; absence is not evidence
            return []

        # Both lookups returning nothing means DNS is unreachable, not "no records".
        if not spf_records and not dmarc_records:
            return []

        findings: list[Finding] = []
        spf = _find_spf(spf_records)
        dmarc = _find_dmarc(dmarc_records)

        if dmarc is None:
            findings.append(self.finding(
                url=f"https://{domain}/",
                summary=f"No DMARC record at `_dmarc.{domain}`.",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    matched=(
                        f"_dmarc.{domain} TXT -> "
                        + (" | ".join(dmarc_records) if dmarc_records else "no records"),
                    ),
                    note="DMARC is the record receiving servers actually act on.",
                ),
                slot="dmarc-missing",
                title="No DMARC policy",
            ))
        else:
            lowered = dmarc.lower()
            if "p=none" in lowered:
                findings.append(self.finding(
                    url=f"https://{domain}/",
                    summary="DMARC exists but the policy is `p=none` (monitor only).",
                    evidence=Evidence(matched=(dmarc,)),
                    slot="dmarc-none",
                    confidence=Confidence.CONFIRMED,
                ))

        # An empty TXT answer is not proof of absence: a truncated or unanswered
        # lookup returns the same empty list. Only claim "no SPF" when the resolver
        # actually answered with records and none of them was SPF.
        if spf is None:
            if spf_records:
                findings.append(self.finding(
                    url=f"https://{domain}/",
                    summary=f"No SPF record at `{domain}`.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(matched=(
                        f"{domain} TXT -> " + " | ".join(spf_records),
                    )),
                    slot="spf-missing",
                    title="No SPF record",
                ))
            # else: the resolver answered with nothing at all. That is a lookup
            # that failed or was truncated, not a domain without SPF.
        else:
            lowered = spf.lower()
            if "+all" in lowered:
                findings.append(self.finding(
                    url=f"https://{domain}/",
                    summary="SPF ends in `+all`, authorising every sender on the internet.",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(matched=(spf,)),
                    slot="spf-permissive",
                    title="SPF allows any sender",
                ))
            elif "?all" in lowered:
                findings.append(self.finding(
                    url=f"https://{domain}/",
                    summary="SPF ends in `?all` (neutral), which provides no enforcement.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(matched=(spf,)),
                    slot="spf-neutral",
                ))

        return findings
