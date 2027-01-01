"""Subdomain takeover: a CNAME that ends at a service anyone can claim.

The decision has been proven by unit tests for months (checks/_pending/lh_sub_001.py).
What was missing is a positive end-to-end sample, and this module is what unblocks
it without pretending: production resolves with the real DNS client, while a lab
sets LOWHUNT_DNS_FIXTURE to a JSON map and the same code path is exercised against
a name whose answer is known. The fixture is read once per scan, from an env var,
and never from anything a target can influence.
"""

from __future__ import annotations

import json
import os
from typing import Iterable

from lowhunt import dnsq, takeover
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

#: Lab-only seam. A production scan leaves this unset and uses the real resolver.
FIXTURE_VAR = "LOWHUNT_DNS_FIXTURE"


def fixture_map() -> dict[str, str]:
    """host -> CNAME from the fixture file, or an empty map when none is set."""
    path = os.environ.get(FIXTURE_VAR, "").strip()
    if not path:
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(k).lower(): str(v) for k, v in data.items()}


@register
class SubdomainTakeoverCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TAKE-001",
        name="Subdomain points at a claimable service",
        severity=Severity.MEDIUM,
        summary=(
            "The host is a CNAME to a service where anyone can register the name. "
            "Whoever claims it serves content on your origin, with your cookies, and "
            "can pass the certificate checks a browser makes for your domain."
        ),
        remediation=(
            "Remove the dangling record, or claim the name yourself and keep it "
            "renewed. Re-check every CNAME that points at a hosting service, and treat "
            "decommissioning a bucket as a DNS change, not a storage change."
        ),
        cwe=("CWE-350",),
        owasp=("A05:2021",),
        tags=("dns", "subdomain", "takeover"),
        cost=1,
    )

    def __init__(self) -> None:
        super().__init__()
        #: injectable so tests never touch a resolver
        self.resolve = dnsq.query_cname

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        host = getattr(subject, "host", "") or ""
        fixture = fixture_map()
        if not host:
            return []
        if getattr(subject, "is_ip", False) and not fixture:
            return []                     # an IP has no CNAME to dangle
        try:
            cname = fixture.get(host.lower(), "") if fixture else self.resolve(host)
        except Exception:  # noqa: S110 - a DNS failure is not a finding
            return []
        claimable, service, why = takeover.fingerprint(host, cname)
        if not claimable:
            return []
        return [self.finding(
            url=subject.origin,
            summary=why,
            confidence=Confidence.FIRM,
            evidence=Evidence(
                request="DNS CNAME " + host + " -> " + takeover.normalise(cname),
                response=service,
                matched=(takeover.normalise(cname),),
                note="a claimable service name; ownership of the target name is what "
                     "decides whether this is live",
            ),
            slot="takeover:" + host,
            title="Subdomain " + host + " can be taken over via " + service,
            cname=cname,
            service=service,
        )]

