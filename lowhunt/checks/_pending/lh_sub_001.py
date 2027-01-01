"""LH-SUB-001, written and tested, deliberately not registered (A9).

Why it is here and not one level up: the decision logic is proven by tests, but
there is no positive end-to-end sample on this machine - that needs a real
dangling CNAME pointing at a claimable service. Registering a rule nothing has
ever seen fire is how a scanner grows rules that lie.

To graduate: point LOWHUNT at a domain whose CNAME ends in a claimable suffix,
watch this fire, add the lab row (or record the real-site evidence), then move
the class into checks/disclosure.py with @register.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt import dnsq, takeover
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck
from lowhunt.models import Confidence, Finding, Severity


class SubdomainTakeoverCheck(TargetCheck):
    """A CNAME that ends at a service where anyone can register the name."""

    meta = CheckMeta(
        id="LH-SUB-001",
        name="Subdomain points at a claimable service",
        severity=Severity.MEDIUM,
        summary=("The host is a CNAME to a service that lets anyone register the name. "
                 "Whoever claims it serves content on your origin, with your cookies."),
        remediation=("Remove the dangling record, or claim the name yourself and keep it "
                     "renewed. Re-check every CNAME that points at a hosting service."),
        cwe=("CWE-350",),
        owasp=("A05:2021",),
        tags=("dns", "subdomain", "takeover"),
        cost=1,
    )

    def __init__(self) -> None:
        super().__init__()
        #: injectable so tests never touch a resolver
        self.resolve = dnsq.query_cname

    async def run(self, ctx: CheckContext, subject) -> Iterable[Finding]:
        host = getattr(subject, "host", "") or ""
        if not host or getattr(subject, "is_ip", False):
            return []
        try:
            cname = self.resolve(host)
        except Exception:  # noqa: S110 - DNS failure is not a finding
            return []
        claimable, service, why = takeover.fingerprint(host, cname)
        if not claimable:
            return []
        return [self.finding(
            url=ctx.root,
            summary=why,
            confidence=Confidence.FIRM,
            slot=cname,
            cname=cname,
            service=service,
        )]
