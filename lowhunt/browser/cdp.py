"""A minimal Chrome DevTools Protocol client - just enough to log in (A5).

The renderer needs one thing from the browser that --dump-dom cannot give it:
session cookies. Injecting them means talking to the DevTools endpoint, which is
a WebSocket, and the project ships zero third-party dependencies - so this module
implements the small part of RFC 6455 that the protocol actually uses: a client
handshake, masked text frames out, unmasked frames in, with the 7/16/64-bit
length forms.

Scope is deliberately narrow: send JSON, read JSON, close. No continuations, no
compression, no binary. A protocol client that tries to cover everything is a
library, and a library is a dependency.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import struct

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def frame(payload: bytes, opcode: int = 0x1) -> bytes:
    """One masked client frame (clients must mask; servers must not)."""
    header = bytes([0x80 | opcode])
    mask = os.urandom(4)
    length = len(payload)
    if length < 126:
        header += bytes([0x80 | length])
    elif length < (1 << 16):
        header += bytes([0x80 | 126]) + struct.pack("!H", length)
    else:
        header += bytes([0x80 | 127]) + struct.pack("!Q", length)
    masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return header + mask + masked


def unmask(payload: bytes, mask: bytes) -> bytes:
    return bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))


def read_exact(sock: socket.socket, count: int) -> bytes:
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("devtools closed the socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_message(sock: socket.socket) -> dict:
    """Read one text frame and decode it as JSON (server frames are unmasked)."""
    first, second = read_exact(sock, 2)
    opcode = first & 0x0F
    masked = bool(second & 0x80)
    length = second & 0x7F
    if length == 126:
        length = struct.unpack("!H", read_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", read_exact(sock, 8))[0]
    mask = read_exact(sock, 4) if masked else b""
    payload = read_exact(sock, length) if length else b""
    if masked:
        payload = unmask(payload, mask)
    if opcode == 0x8:
        raise ConnectionError("devtools closed the connection")
    return json.loads(payload.decode("utf-8") or "{}")


def handshake(sock: socket.socket, host: str, port: int, path: str) -> None:
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        "GET " + path + " HTTP/1.1" + chr(13) + chr(10)
        + "Host: %s:%d" % (host, port) + chr(13) + chr(10)
        + "Upgrade: websocket" + chr(13) + chr(10)
        + "Connection: Upgrade" + chr(13) + chr(10)
        + "Sec-WebSocket-Key: %s" % key + chr(13) + chr(10)
        + "Sec-WebSocket-Version: 13" + chr(13) + chr(10) + chr(13) + chr(10)
    )
    sock.sendall(request.encode("ascii"))
    head = b""
    while b"\r\n\r\n" not in head:
        head += read_exact(sock, 1)
    if b" 101 " not in head.split(b"\r\n")[0] + b" ":
        raise ConnectionError("devtools refused the upgrade: %r" % head[:80])
    _ = GUID  # kept for readers: the accept hash is not verified here


class CDP:
    """One WebSocket to one page target."""

    def __init__(self, ws_url: str, timeout: float = 10.0) -> None:
        from urllib.parse import urlsplit

        parts = urlsplit(ws_url)
        self.host = parts.hostname or "127.0.0.1"
        self.port = parts.port or 80
        self.path = parts.path or "/"
        self._id = 0
        #: messages the browser sent while we were waiting for a reply. Network
        #: events arrive this way, and dropping them (as this used to) is why the
        #: rendered page's own XHR calls were invisible to the crawler.
        self.events: list[dict] = []
        self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        handshake(self.sock, self.host, self.port, self.path)

    def call(self, method: str, **params) -> dict:
        self._id += 1
        message = {"id": self._id, "method": method}
        if params:
            message["params"] = params
        self.sock.sendall(frame(json.dumps(message).encode("utf-8")))
        while True:
            reply = read_message(self.sock)
            if reply.get("id") == self._id:
                return reply
            if "method" in reply:
                if len(self.events) < 500:
                    self.events.append(reply)

    def take_events(self) -> list[dict]:
        """Hand over the events collected since the last call, and clear them."""
        collected, self.events = self.events, []
        return collected

    def set_cookies(self, cookies: dict, url: str) -> int:
        """Inject a cookie jar into the page; returns how many were accepted."""
        accepted = 0
        for name, value in (cookies or {}).items():
            reply = self.call("Network.setCookie", name=name, value=str(value), url=url)
            if reply.get("result", {}).get("success"):
                accepted += 1
        return accepted

    def evaluate(self, expression: str) -> str:
        reply = self.call("Runtime.evaluate", expression=expression,
                          returnByValue=True, awaitPromise=True)
        return str(reply.get("result", {}).get("result", {}).get("value", ""))

    def close(self) -> None:
        try:
            self.sock.sendall(frame(b"", opcode=0x8))
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


__all__ = ["CDP", "frame", "handshake", "read_message", "unmask"]
