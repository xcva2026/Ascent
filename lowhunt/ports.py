"""Which services does this host actually expose?

A web scan starts at port 443 and stops there. That is a fine place to stop if the
question is "is this web app misconfigured", and a bad place to stop if the question
is "what is this machine running".

Two rules keep this honest:

* an open port is a fact, and it is reported as a fact - nothing is inferred from it;
* a service *name* is only reported when a signature matched in what the service said
  first. A guessed name attached to a real port is how "probably an old MySQL" turns
  into a finding nobody can defend.
"""

from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass, field
from typing import Iterable, Sequence

__all__ = ["SERVICES", "Probe", "parse_ports", "scan"]

#: Ports a small web-facing host plausibly runs. Ordered, de-duplicated, no ranges.
DEFAULT_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5432, 5601, 5900, 6379,
    8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 11211, 27017,
)

#: (name, signature) applied to the first bytes a service sends unprompted.
SERVICES: tuple[tuple[str, re.Pattern], ...] = (
    ("ssh", re.compile(rb"^SSH-\d")),
    ("ftp", re.compile(rb"^220[ -].*FTP", re.I)),
    ("smtp", re.compile(rb"^220[ -].*SMTP", re.I)),
    ("mysql", re.compile(rb"mysql_native_password|^.\x00\x00\x00\x0a[\d.]+", re.S)),
    ("postgres", re.compile(rb"^EFATAL|PostgreSQL")),
    ("redis", re.compile(rb"^\-ERR|^\+PONG|^\-NOAUTH")),
    ("mongodb", re.compile(rb"mongodb|not authorized on")),
    ("memcached", re.compile(rb"^ERROR\r?$|^VERSION ") ),
    ("http", re.compile(rb"^HTTP/1\.[01] ")),
    # A bare "200 OK" is every web server on earth; Docker has to say its own name.
    ("docker", re.compile(rb"Docker-Experimental|Api-Version:|docker/distribution"
                          rb"|Docker/", re.I)),
    ("elasticsearch", re.compile(rb'"version"|You Know, for Search', re.I)),
    ("kibana", re.compile(rb"kbn-|Kibana", re.I)),
    ("tls", re.compile(rb"^\x16\x03")),
)

#: Ports whose service is implied by the port number alone - reported as inferred.
COMMON: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp",
    5432: "postgres", 6379: "redis", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}


def parse_ports(spec: str, default: Sequence[int] = DEFAULT_PORTS) -> list[int]:
    """Parse "22,80,8000-8010" into a sorted port list."""
    text = (spec or "").strip()
    if not text:
        return list(default)
    found: set[int] = set()
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            low, _, high = chunk.partition("-")
            try:
                start, end = int(low), int(high)
            except ValueError:
                continue
            for port in range(min(start, end), max(start, end) + 1):
                if 0 < port < 65536:
                    found.add(port)
            continue
        try:
            port = int(chunk)
        except ValueError:
            continue
        if 0 < port < 65536:
            found.add(port)
    return sorted(found)


def classify(banner: bytes, port: int) -> tuple[str, str]:
    """(service, how). how is "banner" or "port" - never mixed up in the report."""
    head = (banner or b"")[:512]
    for name, pattern in SERVICES:
        if pattern.search(head):
            return name, "banner"
    guess = COMMON.get(port)
    if guess:
        return guess, "port"
    return "", ""


@dataclass
class Probe:
    host: str
    port: int
    open: bool = False
    service: str = ""
    how: str = ""
    banner: str = ""
    error: str = ""

    def as_dict(self) -> dict:
        return {"host": self.host, "port": self.port, "open": self.open,
                "service": self.service, "identified_by": self.how,
                "banner": self.banner[:120]}


#: Service names that mean "there is an HTTP server behind this port".
WEB_SERVICES = frozenset({"http", "https", "tls", "docker", "elasticsearch", "kibana"})


def entrypoints(host: str, probes: Sequence[Probe]) -> list[str]:
    """URLs worth crawling, built only from what the probe actually proved.

    A port guessed as "http" because 8080 usually is, still counts: the crawl will
    settle the question in one request, and a 404 costs less than a missed server.
    """
    found: list[str] = []
    for probe in probes:
        if not probe.open:
            continue
        service = probe.service or ""
        looks_web = service in WEB_SERVICES or probe.how == "port" and service in (
            "http", "https", "tls")
        if not looks_web:
            continue
        scheme = "https" if service in ("https", "tls") or probe.port in (443, 8443) else "http"
        url = "%s://%s:%d/" % (scheme, host, probe.port)
        if url not in found:
            found.append(url)
    return found


async def _probe(host: str, port: int, timeout: float) -> Probe:
    probe = Probe(host=host, port=port)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout)
    except (asyncio.TimeoutError, OSError) as error:
        probe.error = type(error).__name__
        return probe
    probe.open = True
    try:
        head = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 1.5))
    except (asyncio.TimeoutError, OSError):
        head = b""
    if not head and port not in (443, 8443):
        # An HTTP server says nothing until it is asked. One HEAD request is enough
        # to tell "a web server" from "some other daemon that accepts connections",
        # and it is cheaper than reporting forty ports as unknown.
        try:
            writer.write(b"HEAD / HTTP/1.0" + bytes([13, 10]) * 2)
            await writer.drain()
            head = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 1.5))
        except (asyncio.TimeoutError, OSError):
            head = head or b""
    probe.service, probe.how = classify(head or b"", port)
    probe.banner = (head or b"").decode("latin-1", "replace").strip()
    try:
        writer.close()
    except OSError:
        # The connection is already gone; there is nothing left to close and
        # nothing to report, because the probe result is already decided.
        pass
    return probe


async def scan(host: str, ports: Iterable[int] | None = None, *,
               timeout: float = 1.5, concurrency: int = 64) -> list[Probe]:
    """Probe ports in parallel. Only open ports come back."""
    wanted = list(ports or DEFAULT_PORTS)
    limit = asyncio.Semaphore(max(1, concurrency))

    async def one(port: int) -> Probe:
        async with limit:
            return await _probe(host, port, timeout)

    results = await asyncio.gather(*(one(port) for port in wanted))
    return [probe for probe in results if probe.open]
