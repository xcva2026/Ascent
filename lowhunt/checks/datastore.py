"""A datastore that answers without a password, reported as a finding.

This check is not page-driven: the port scanner finds the port, and this module turns
what the service said into a finding. It is still a registered check so that severity,
CWE, OWASP and remediation come from one place instead of being invented at the call
site.

Three states, and only one of them is a finding:

    no-auth        -> HIGH, confirmed       (it answered a command that needs no password)
    auth-required  -> nothing               (alive and configured is not a vulnerability)
    unknown        -> nothing               (something is listening; that is all we know)
"""

from __future__ import annotations

from typing import Iterable

from lowhunt import rawservice
from lowhunt.checks.contract import CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Finding, Observation, Severity

__all__ = ["DatastoreExposed", "probe_finding"]


async def probe_finding(host: str, port: int, service: str, *,
                        timeout: float = 3.0) -> Finding | None:
    """One handshake. A Finding only when the service answered without credentials."""
    verdict = await rawservice.probe(host, port, service, timeout=timeout)
    if not verdict.exposed:
        return None
    return Finding(
        check_id="LH-DS-001",
        title="%s reachable without authentication" % verdict.service.upper(),
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        url="%s:%d" % (host, port),
        summary=("The service answered a command that requires no credentials, so anyone "
                 "who can reach this port can read or write its data. This is not a "
                 "banner guess: the reply itself is the evidence."),
        remediation=("Bind the service to localhost or a private network, require a "
                     "password, and firewall the port."),
        detail="probed with the service's own protocol; no exploit was run",
        cwe=("CWE-306",),
        owasp=("A07:2021",),
        tags=("exposure", "network"),
        evidence={
            "request": service + " native handshake",
            "response": verdict.evidence,
            "note": "state=%s; exposure decided by the reply, not by the port" % verdict.state,
        },
        meta={"port": port, "service": verdict.service, "state": verdict.state},
    )


@register
class DatastoreExposed(TargetCheck):
    """Registered for its metadata; driven by the port scanner, not by a page."""

    meta = CheckMeta(
        id="LH-DS-001",
        name="Datastore reachable without authentication",
        severity=Severity.HIGH,
        summary=("A Redis/Memcached-style service answered a command that requires no "
                 "credentials."),
        remediation=("Require authentication, bind to a private interface, and firewall "
                     "the port."),
        cwe=("CWE-306",),
        owasp=("A07:2021",),
        tags=("exposure", "network"),
        cost=1,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        """Nothing per page: the engine calls probe_finding after the port scan."""
        return []
