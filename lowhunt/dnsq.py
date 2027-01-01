"""Minimal DNS TXT resolution over UDP, with no third-party dependency.

``dnspython`` is not available in this environment, but two checks (SPF and
DMARC) need TXT records and both are pure *read* operations against public
infrastructure. Rather than pull in a dependency for two lookups, this module
builds and parses the wire format directly - it is about 90 lines and the format
has not changed since 1987.

Deliberate limitations, all of which fail closed:

* only ``QTYPE=TXT``, only ``QCLASS=IN``;
* a short timeout and no retry loop, because a slow resolver must never delay a
  scan;
* any parse problem returns ``[]`` rather than raising, so a check simply
  produces nothing instead of failing the scan.
"""

from __future__ import annotations

import os
import random
import socket
import struct
from typing import Iterable

QTYPE_TXT = 16
QCLASS_IN = 1
_FLAG_RD = 0x0100

#: tried in order when no resolver is configured or discovered
_FALLBACK_SERVERS = ("8.8.8.8", "1.1.1.1", "223.5.5.5")

MAX_TXT_LENGTH = 2048

#: the answer-truncated flag (RFC 1035 4.1.1)
_FLAG_TC = 0x0200


# --------------------------------------------------------------------------- #
# packet building
# --------------------------------------------------------------------------- #


def build_query(name: str, qtype: int = QTYPE_TXT) -> bytes:
    transaction_id = random.randint(0, 0xFFFF)
    header = struct.pack(">HHHHHH", transaction_id, _FLAG_RD, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", qtype, QCLASS_IN)
    return header + question


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna") if any(ord(c) > 127 for c in label) else label.encode()
        if len(raw) > 63:
            raise ValueError(f"label too long: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


# --------------------------------------------------------------------------- #
# packet parsing
# --------------------------------------------------------------------------- #


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) domain name; returns (name, next offset)."""
    labels: list[str] = []
    jumped = False
    resume_at = offset
    seen: set[int] = set()

    while offset < len(data):
        length = data[offset]
        if length & 0xC0 == 0xC0:              # compression pointer
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                resume_at = offset + 2
            jumped = True
            if pointer in seen or pointer >= len(data):
                break
            seen.add(pointer)
            offset = pointer
            continue
        if length == 0:
            offset += 1
            break
        chunk = data[offset + 1: offset + 1 + length]
        if len(chunk) < length:
            break
        labels.append(chunk.decode("latin-1"))
        offset += 1 + length

    name = ".".join(labels)
    return name, (resume_at if jumped else offset)


def parse_txt_response(data: bytes, expected_id: int) -> list[str]:
    if len(data) < 12:
        return []
    transaction_id, _flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if transaction_id != expected_id:
        return []

    offset = 12
    for _ in range(qdcount):                    # skip the echoed question
        _name, offset = _read_name(data, offset)
        offset += 4

    records: list[str] = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        _name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset: offset + 10])
        offset += 10
        rdata = data[offset: offset + rdlength]
        offset += rdlength
        if rtype != QTYPE_TXT:
            continue
        records.append(_decode_txt_rdata(rdata))
    return [r for r in records if r]




QTYPE_CNAME = 5


def parse_cname_response(data: bytes, expected_id: int) -> str:
    """The CNAME target from one answer section, or "" (A9 needs the chain start)."""
    if len(data) < 12:
        return ""
    transaction_id, _flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if transaction_id != expected_id:
        return ""
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(data, offset)
        offset += 4
    for _ in range(ancount):
        if offset >= len(data):
            break
        _name, offset = _read_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset: offset + 10])
        offset += 10
        if rtype == QTYPE_CNAME:
            target, _ = _read_name(data, offset)
            return target.rstrip(".")
        offset += rdlength
    return ""


def query_cname(name: str, *, timeout: float = 1.5,
                servers: tuple[str, ...] | None = None) -> str:
    """Resolve one CNAME hop, following the TC -> TCP fallback like TXT does."""
    if not name:
        return ""
    try:
        packet = build_query(name, QTYPE_CNAME)
    except (ValueError, UnicodeError):
        return ""
    transaction_id = struct.unpack(">H", packet[:2])[0]
    for server in (tuple(servers) if servers else discover_resolvers()):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
        except (OSError, socket.timeout):
            continue
        finally:
            sock.close()
        if len(data) >= 12 and struct.unpack(">H", data[2:4])[0] & _FLAG_TC:
            data = _query_tcp(server, packet, timeout) or data
        target = parse_cname_response(data, transaction_id)
        if target:
            return target
    return ""

def _decode_txt_rdata(rdata: bytes) -> str:
    """TXT RDATA is a sequence of <length><bytes> chunks that concatenate."""
    chunks: list[str] = []
    index = 0
    while index < len(rdata):
        length = rdata[index]
        index += 1
        chunk = rdata[index: index + length]
        index += length
        chunks.append(chunk.decode("utf-8", errors="replace"))
    return "".join(chunks)[:MAX_TXT_LENGTH]


# --------------------------------------------------------------------------- #
# servers
# --------------------------------------------------------------------------- #


def discover_resolvers() -> tuple[str, ...]:
    """Configured server, then the platform's, then public fallbacks."""
    override = os.environ.get("LOWHUNT_DNS_SERVER", "").strip()
    if override:
        return (override,)

    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    servers.append(parts[1])
    except OSError:
        pass

    servers.extend(s for s in _FALLBACK_SERVERS if s not in servers)
    return tuple(servers)


# --------------------------------------------------------------------------- #
# public API
# --------------------------------------------------------------------------- #


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    """Read exactly ``length`` bytes, or b"" when the stream ends early."""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            return b""
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _query_tcp(server: str, packet: bytes, timeout: float) -> bytes:
    """Repeat the question over TCP; b"" when the connection fails."""
    try:
        with socket.create_connection((server, 53), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            header = _recv_exact(sock, 2)
            if len(header) < 2:
                return b""
            (length,) = struct.unpack(">H", header)
            return _recv_exact(sock, length)
    except (OSError, socket.timeout):
        return b""


def query_txt(name: str, *, timeout: float = 1.5,
              servers: Iterable[str] | None = None) -> list[str]:
    """Return the TXT records for ``name``. Blocking; call via a thread.

    Never raises. An unreachable resolver, a malformed reply, or a timeout all
    produce ``[]``, which the caller treats as "no signal" rather than "absent
    record" - the distinction matters, so checks should not report a missing
    DMARC record merely because DNS was unreachable.
    """
    if not name:
        return []
    try:
        packet = build_query(name)
    except (ValueError, UnicodeError):
        return []

    transaction_id = struct.unpack(">H", packet[:2])[0]
    candidates = tuple(servers) if servers else discover_resolvers()

    for server in candidates:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(4096)
        except (OSError, socket.timeout):
            continue
        finally:
            sock.close()

        # RFC 1035 4.2.2: when the TC bit is set the UDP answer is a fragment.
        # cloudflare.com is the worked example - its TXT set does not fit in 512
        # bytes, so the resolver truncates and a UDP-only client reads "no records"
        # for a domain that publishes SPF. Retry the same question over TCP.
        if len(data) >= 12:
            flags = struct.unpack(">H", data[2:4])[0]
            if flags & _FLAG_TC:
                data = _query_tcp(server, packet, timeout) or data

        records = parse_txt_response(data, transaction_id)
        if records:
            return records
        # a valid but empty answer is authoritative - stop trying other servers
        if len(data) >= 12:
            return []
    return []


__all__ = [
    "build_query",
    "discover_resolvers",
    "parse_txt_response",
    "query_txt",
]
