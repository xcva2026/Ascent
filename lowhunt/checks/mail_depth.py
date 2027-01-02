"""Mail authentication depth: MTA-STS, TLS-RPT and DKIM.

SPF and DMARC say who may send mail for a domain. These three say whether the
transport to the receiving MX is forced to use TLS (MTA-STS), whether failures
are reported (TLS-RPT), and whether messages carry a verifiable signature
(DKIM). All three are public DNS records, so the check is read-only and
requires no connection to the mail server.

Like ``emailsec.py``: a resolver failure is not evidence of absence, and the
checks are skipped for IP-address targets.
"""

from __future__ import annotations

import asyncio
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.dnsq import query_txt
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target
from lowhunt.utils import site_key

#: Common DKIM selectors, tried in order. A domain that signs mail with a
#: provider usually publishes one of these; an unknown custom selector can only
#: produce a false "missing", so the finding says which selectors were tried.
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "s1", "k1")


def has_mta_sts(records: Iterable[str]) -> bool:
    return any(record.strip().lower().startswith("v=stsv1") for record in records)


def has_tls_rpt(records: Iterable[str]) -> bool:
    return any(record.strip().lower().startswith("v=tlsrptv1") for record in records)


def has_dkim(records: Iterable[str]) -> bool:
    for record in records:
        lowered = record.strip().lower()
        if "v=dkim1" in lowered or "p=" in lowered:
            return True
    return False


async def _txt(name: str, timeout: float = 1.5) -> list[str]:
    try:
        return await asyncio.to_thread(query_txt, name, timeout=timeout)
    except Exception:  # noqa: S110 - DNS is best effort; absence is not evidence
        return []


async def _domain_alive(domain: str) -> bool:
    """A non-empty apex TXT answer proves the resolver answered for this zone."""
    return bool(await _txt(domain))


@register
class MtaStsCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-EML-002", name="MTA-STS policy record missing",
        severity=Severity.LOW,
        summary=("The domain publishes no `_mta-sts` TXT record. Without MTA-STS a "
                 "receiving mail server has no way to know it should refuse a "
                 "downgrade to plaintext SMTP, so an attacker on the path can strip "
                 "STARTTLS and read the mail."),
        remediation=("Publish `_mta-sts.<domain>` TXT with `v=STSv1; id=...`, serve "
                     "the policy at `https://mta-sts.<domain>/.well-known/mta-sts.txt` "
                     "with `mode: enforce`, and rotate the id on every change."),
        cwe=("CWE-319", "CWE-757"), owasp=("A02:2021",), tags=("email", "dns", "tls"),
        cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.is_ip:
            return []
        domain = site_key(subject.host) or subject.host
        if not await _domain_alive(domain):
            return []
        records = await _txt(f"_mta-sts.{domain}")
        if has_mta_sts(records):
            return []
        return [self.finding(
            url=f"https://{domain}/",
            summary=f"No MTA-STS record at `_mta-sts.{domain}`.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                matched=(f"_mta-sts.{domain} TXT -> "
                         + (" | ".join(records) if records else "no records"),),
                note="MTA-STS is what tells a sender to require TLS for this domain.",
            ),
            slot="mta-sts-missing",
        )]


@register
class TlsRptCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-EML-003", name="TLS-RPT reporting record missing",
        severity=Severity.LOW,
        summary=("The domain publishes no `_smtp._tls` TXT record, so senders have "
                 "nowhere to report TLS failures. Downgrade attacks and broken "
                 "certificates on the MX path stay invisible."),
        remediation=("Publish `_smtp._tls.<domain>` TXT with "
                     "`v=TLSRPTv1; rua=mailto:tlsrpt@<domain>` and route the reports "
                     "to a monitored mailbox."),
        cwe=("CWE-319",), owasp=("A02:2021",), tags=("email", "dns", "tls"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.is_ip:
            return []
        domain = site_key(subject.host) or subject.host
        if not await _domain_alive(domain):
            return []
        records = await _txt(f"_smtp._tls.{domain}")
        if has_tls_rpt(records):
            return []
        return [self.finding(
            url=f"https://{domain}/",
            summary=f"No TLS-RPT record at `_smtp._tls.{domain}`.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                matched=(f"_smtp._tls.{domain} TXT -> "
                         + (" | ".join(records) if records else "no records"),),
            ),
            slot="tls-rpt-missing",
        )]


@register
class DkimCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-EML-004", name="DKIM signing record not found",
        severity=Severity.LOW,
        summary=("None of the common DKIM selectors carries a public key record. "
                 "Without DKIM, a message claiming to come from this domain has no "
                 "cryptographic signature, and DMARC can only fall back to SPF."),
        remediation=("Configure DKIM signing with the mail provider, publish the "
                     "selector's public key as `<selector>._domainkey.<domain>` TXT, "
                     "and rotate keys yearly."),
        cwe=("CWE-290", "CWE-345"), owasp=("A02:2021",), tags=("email", "dns"), cost=4,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if subject.is_ip:
            return []
        domain = site_key(subject.host) or subject.host
        if not await _domain_alive(domain):
            return []
        found: list[str] = []
        for selector in DKIM_SELECTORS:
            records = await _txt(f"{selector}._domainkey.{domain}")
            if has_dkim(records):
                found.append(selector)
        if found:
            return []
        return [self.finding(
            url=f"https://{domain}/",
            summary="No DKIM key found on the common selectors ("
                    + ", ".join(DKIM_SELECTORS) + ").",
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(
                matched=tuple(f"{s}._domainkey.{domain} -> none" for s in DKIM_SELECTORS),
                note="A custom selector name would not be found; confirm with the "
                     "mail administrator before filing.",
            ),
            slot="dkim-missing",
        )]
