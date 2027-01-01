"""Request smuggling: proven by two responses, not by two header names.

A server that accepts both Content-Length and Transfer-Encoding is *ambiguous*; that is
a configuration observation, not a smuggling bug. Smuggling is proven when one request
produces two responses - the front end forwarded a prefix it never intended to, and the
back end answered it separately.

So this check sends the ambiguous message once and counts status lines in what comes
back. Two means the two tiers disagreed about where the body ended. One means they
agreed (or there is only one tier) and nothing is reported.

Because the message is deliberately malformed, the check only runs under --aggressive:
sending it at a third-party site without being asked is not a scan, it is a probe of
somebody else's infrastructure.
"""

from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt import rawhttp
from lowhunt.checks.contract import CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

__all__ = ["SmuggleCheck", "count_responses"]

#: How many status lines came back for one request.
_STATUS = re.compile(rb"HTTP/1\.[01] \d{3}")


def count_responses(raw: bytes) -> int:
    return len(_STATUS.findall(raw or b""))


@register
class SmuggleCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SMGL-001",
        name="Request smuggling: one request, two responses",
        severity=Severity.HIGH,
        summary=("A request carrying both Content-Length and Transfer-Encoding produced "
                 "more than one response. That means two hops parsed the message "
                 "differently and one of them answered a request it was never sent."),
        remediation=("Reject messages that carry both framings, normalise at the edge, "
                     "and make every hop agree on one rule."),
        cwe=("CWE-444",),
        owasp=("A04:2021",),
        tags=("smuggling", "http"),
        cost=3,
        #: The probe is deliberately malformed, so it must never run unless asked.
        aggressive=True,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        if not getattr(ctx.config, "aggressive", False):
            return []
        parts = urlsplit(subject.url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if not host:
            return []
        # One probe per URL, not one per target: the first page would otherwise
        # consume the allowance and every later page would quietly return nothing.
        if not ctx.claim("smuggle:" + subject.url, 1):
            return []
        body = b"0\r\n\r\nGET /lhsmug HTTP/1.1\r\nHost: " + host.encode() + b"\r\n\r\n"
        payload = rawhttp.http_bytes(
            "POST", parts.path or "/", parts.netloc or host,
            headers={"Connection": "keep-alive"}, body=body, framing="both")
        response = await rawhttp.exchange(host, port, payload, timeout=4.0,
                                         tls=parts.scheme == "https")
        seen = count_responses(response.raw)
        if seen < 2:
            return []
        first_line = response.raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        return [self.finding(
            url=subject.url,
            summary=("One request produced %d responses: the two hops disagreed about "
                     "where the body ended." % seen),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request="POST with both Content-Length and Transfer-Encoding",
                response="%d status line(s); first: %s" % (seen, first_line)),
            slot="smuggling", title="One request produced two responses",
        )]
