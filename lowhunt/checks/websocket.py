"""WebSocket endpoints, probed by hand at the handshake.

A WebSocket has no same-origin policy of its own: the browser sends an Origin
header and the server decides. A server that upgrades for any Origin hands the
socket to any page the victim visits, which is the browser-side half of a
cross-site hijack.

The probe is the handshake and nothing else: one request, one status line. The
check does not open the socket, does not speak the protocol and does not read a
frame - a 101 for a foreign Origin is already the finding.
"""

from __future__ import annotations

import asyncio
import functools
import re
import socket
import ssl
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Constructor forms seen in the wild: a literal (absolute or a path), or a URL
#: assembled from location at runtime - which is the form most apps use, because
#: they cannot know their own hostname at build time.
CTOR = re.compile(r"new\s+WebSocket\s*\(\s*(['\"])([^'\"]+)\1")
HOST_FORM = re.compile(
    r"new\s+WebSocket\s*\(\s*['\"]ws(s?)://['\"]\s*\+\s*location\.host\s*\+\s*['\"]([^'\"]*)['\"]",
)

#: A foreign origin the target does not own, used only if the page has no origin
#: of its own to compare against.
FOREIGN_ORIGIN = "https://lhws.example.invalid"


def candidates(script: str, page_url: str) -> list[str]:
    """ws:// URLs the script constructs, resolved against the page it came from."""
    parts = urlsplit(page_url)
    scheme = "wss" if parts.scheme == "https" else "ws"
    out: list[str] = []
    for match in HOST_FORM.finditer(script):
        secure, tail = match.groups()
        path = tail if tail.startswith("/") else "/" + tail
        out.append(("wss" if secure else scheme) + "://" + parts.netloc + path)
    for match in CTOR.finditer(script):
        literal = match.group(2)
        if literal.startswith(("ws://", "wss://")):
            if literal in ("ws://", "wss://"):
                continue                  # a bare scheme from the location.host form
            out.append(literal)
            continue
        path = literal if literal.startswith("/") else "/" + literal
        out.append(scheme + "://" + parts.netloc + path)
    return list(dict.fromkeys(url for url in out if url.startswith(("ws://", "wss://"))))


def handshake(url: str, origin: str, *, timeout: float = 6.0) -> tuple[int, str]:
    """Send the upgrade request; return (status code, response head)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "wss" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    key = "dGhlIHNhbXBsZSBub25jZQ=="
    request = (
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + host + ":" + str(port) + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: " + key + "\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Origin: " + origin + "\r\n"
        "\r\n"
    ).encode("ascii", "replace")
    raw = socket.create_connection((host, port), timeout=timeout)
    try:
        if parts.scheme == "wss":
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            raw = context.wrap_socket(raw, server_hostname=host)
        raw.sendall(request)
        head = raw.recv(2048).decode("latin-1", "replace")
    finally:
        raw.close()
    status = 0
    first = head.split("\r\n", 1)[0]
    pieces = first.split()
    if len(pieces) >= 2 and pieces[1].isdigit():
        status = int(pieces[1])
    return status, head[:600]


@register
class WebSocketOriginCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-WS-001",
        name="WebSocket upgrade accepted from a foreign Origin",
        severity=Severity.MEDIUM,
        summary=(
            "A WebSocket endpoint completes the upgrade without checking the Origin "
            "header. A browser sends that header, so any page the victim visits can "
            "open this socket with the victim cookies attached; nothing in the same-"
            "origin policy prevents it."
        ),
        remediation=(
            "Check the Origin header on the upgrade and reject anything outside an "
            "explicit allowlist. Bind the session to the socket, and treat messages as "
            "untrusted input even after the check."
        ),
        cwe=("CWE-346", "CWE-1385"),
        owasp=("A01:2021",),
        tags=("websocket", "client-side", "cors"),
        cost=4,
    )

    MAX_SCRIPTS = 8

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        scripts = tuple(getattr(subject, "inline_js", ()) or ())[:self.MAX_SCRIPTS]
        urls: list[str] = []
        for script in scripts:
            urls.extend(candidates(script, subject.url))
        urls = list(dict.fromkeys(urls))[:3]
        if not urls or not ctx.claim("ws.probes", 3):
            return []
        loop = asyncio.get_running_loop()
        findings: list[Finding] = []
        for url in urls:
            if ctx.budget_left <= 1:
                break
            origin = FOREIGN_ORIGIN
            try:
                status, head = await loop.run_in_executor(
                    None, functools.partial(handshake, url, origin))
            except Exception:  # noqa: S110 - a refused socket is not evidence
                continue
            if status != 101:
                continue
            findings.append(self.finding(
                url=subject.url,
                summary=(
                    "The WebSocket endpoint completed the upgrade for " + origin
                    + ", an origin this target does not own. Any page can open this "
                    "socket with the visitor cookies attached."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request="GET " + url + " (Upgrade: websocket, Origin: " + origin + ")",
                    response=head,
                    matched=("101 Switching Protocols",),
                    note="handshake only; no frame was sent",
                ),
                slot="ws:" + url,
                title="WebSocket accepts a foreign Origin",
                socket_url=url,
            ))
        return findings
