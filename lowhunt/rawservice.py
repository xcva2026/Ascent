"""Ask a non-HTTP service one question and report what it answers.

Only three verdicts exist, and they are kept apart on purpose:

* "open, no auth" - the service answered a command that requires no credentials;
* "open, auth required" - it answered with a refusal, which proves it is alive and
  configured;
* "open, unknown" - something is listening and it did not explain itself.

The third one is not a finding. Reporting "port open" as "service exposed" is how
scan reports become noise.
"""

from __future__ import annotations

from dataclasses import dataclass

from lowhunt import rawhttp

__all__ = ["Verdict", "SERVICES", "probe"]

#: (service, port, payload, marker that means "it answered without credentials")
SERVICES: tuple[tuple[str, int, bytes, bytes], ...] = (
    ("redis", 6379, b"PING\r\n", b"+PONG"),
    ("memcached", 11211, b"version\r\n", b"VERSION "),
    #: Elasticsearch answers a bare GET with its cluster identity when it wants no
    #: credentials. The tagline is the giveaway; a 401 carries no such string.
    ("elasticsearch", 9200, b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n",
     b"cluster_name"),
)

#: Answers that prove the service is up but refusing.
REFUSALS = {
    "redis": (b"-NOAUTH", b"-ERR operation not permitted", b"NOAUTH"),
    "memcached": (b"CLIENT_ERROR", b"SERVER_ERROR"),
    "elasticsearch": (b'401 Unauthorized', b'"security_exception"',
                      b"missing authentication credentials"),
}


@dataclass
class Verdict:
    host: str
    port: int
    service: str
    state: str = "unknown"        # no-auth | auth-required | unknown | closed
    evidence: str = ""

    @property
    def exposed(self) -> bool:
        return self.state == "no-auth"

    def as_dict(self) -> dict:
        return {"host": self.host, "port": self.port, "service": self.service,
                "state": self.state, "exposed": self.exposed,
                "evidence": self.evidence[:160]}


async def probe(host: str, port: int, service: str, *, timeout: float = 3.0) -> Verdict:
    """One handshake, one verdict. No escalation, no second attempt with a different word."""
    name = (service or "").lower()
    payload, marker = b"", b""
    for label, default_port, request, answer in SERVICES:
        if label == name:
            payload, marker, port = request, answer, port or default_port
            break
    if not payload:
        return Verdict(host=host, port=port, service=name,
                       evidence="no native handshake for this service")
    response = await rawhttp.exchange(host, port, payload, timeout=timeout)
    verdict = Verdict(host=host, port=port, service=name,
                      evidence=response.text()[:160] or response.error)
    if not response.ok:
        verdict.state = "closed" if response.error else "unknown"
        return verdict
    if marker and marker in response.raw:
        verdict.state = "no-auth"
        return verdict
    for refusal in REFUSALS.get(name, ()):
        if refusal in response.raw:
            verdict.state = "auth-required"
            return verdict
    verdict.state = "unknown"
    return verdict
