"""Bytes on a socket, because some services do not speak HTTP.

httpx is the right tool for a web scan and the wrong tool for asking a Redis server
whether it wants a password. This module is the small, boring layer that sends exactly
what it is given and returns exactly what came back - no framing decisions, no retries,
no interpretation.

The one rule it does enforce: every exchange is bounded in time and in bytes. An open
port that says nothing must not turn into a hung scan.
"""

from __future__ import annotations

import asyncio
import ssl
from dataclasses import dataclass, field

__all__ = ["RawResponse", "exchange", "http_bytes", "SERVICES"]

#: Bounded read: enough for a status line and a banner, not enough to hang.
MAX_BYTES = 64 * 1024


@dataclass
class RawResponse:
    status: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    raw: bytes = b""
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.error == "" and bool(self.raw)

    def text(self) -> str:
        return self.raw.decode("latin-1", "replace")

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")

    def as_dict(self) -> dict:
        return {"status": self.status, "headers": dict(self.headers),
                "bytes": len(self.raw), "error": self.error}


def parse(raw: bytes) -> RawResponse:
    """Status line + headers if it looks like HTTP; otherwise keep the bytes as-is."""
    response = RawResponse(raw=raw, body=raw)
    if not raw:
        return response
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if lines and lines[0].startswith(b"HTTP/"):
        response.status = lines[0].decode("latin-1", "replace")
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            if value:
                response.headers[name.decode("latin-1").strip().lower()] = (
                    value.decode("latin-1").strip())
        response.body = body
    return response


async def exchange(host: str, port: int, payload: bytes, *, timeout: float = 3.0,
                   tls: bool = False, read_limit: int = MAX_BYTES) -> RawResponse:
    """Send payload verbatim and read until the peer stops talking or the cap hits."""
    context = ssl._create_unverified_context() if tls else None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context), timeout=timeout)
    except (asyncio.TimeoutError, OSError) as error:
        return RawResponse(error=type(error).__name__)
    chunks: list[bytes] = []
    total = 0
    try:
        writer.write(payload)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        while total < read_limit:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as error:
        return RawResponse(error=type(error).__name__, raw=b"".join(chunks))
    finally:
        try:
            writer.close()
        except OSError:
            pass
    return parse(b"".join(chunks))


def http_bytes(method: str, path: str, host: str, *, headers: dict[str, str] | None = None,
               body: bytes = b"", framing: str = "length",
               chunk_size: int = 0) -> bytes:
    """Build a request by hand. framing is "length", "chunked" or "both".

    "both" exists only to produce the ambiguous message a smuggling test needs; the
    scanner never sends it without being asked to.
    """
    lines = ["%s %s HTTP/1.1" % (method.upper(), path or "/"), "Host: " + host]
    for name, value in (headers or {}).items():
        lines.append("%s: %s" % (name, value))
    if framing in ("length", "both"):
        lines.append("Content-Length: %d" % len(body))
    if framing in ("chunked", "both"):
        lines.append("Transfer-Encoding: chunked")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    if framing == "chunked":
        size = chunk_size or max(1, len(body))
        for start in range(0, len(body), size):
            piece = body[start:start + size]
            raw += ("%x\r\n" % len(piece)).encode("latin-1") + piece + b"\r\n"
        raw += b"0\r\n\r\n"
    else:
        raw += body
    return raw


#: Native handshakes for services that never speak HTTP, with what "no auth" looks like.
SERVICES: tuple[tuple[str, int, bytes, str], ...] = (
    ("redis", 6379, b"PING\r\n", "+PONG"),
    ("memcached", 11211, b"version\r\n", "VERSION "),
    ("mongodb", 27017, b"", ""),          # talks first; presence is the signal
)
