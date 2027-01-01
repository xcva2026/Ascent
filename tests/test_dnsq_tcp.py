"""A truncated UDP answer must not read as "no records".

The TXT set for a large domain does not fit in a 512-byte UDP datagram, so the
resolver sets TC and sends a fragment. The client used to parse that fragment and
return [], which the SPF check read as absence - a real scan of cloudflare.com
reported nothing for a domain that publishes SPF. RFC 1035 4.2.2 says to retry
over TCP; this test pins the framing.
"""

from __future__ import annotations

import struct

from lowhunt import dnsq


class _FakeSocket:
    def __init__(self, reply: bytes) -> None:
        self.reply = reply
        self.sent = b""
        self.read = reply          # bytes still waiting to be read

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, value):
        pass

    def sendall(self, data):
        self.sent = data

    def recv(self, length):
        chunk, self.read = self.read[:length], self.read[length:]
        return chunk


def test_tcp_query_frames_the_message_with_a_length_prefix(monkeypatch):
    packet = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    payload = b"\x12\x34" + b"\x81\x80" + b"\x00" * 10
    fake = _FakeSocket(struct.pack(">H", len(payload)) + payload)
    monkeypatch.setattr(dnsq.socket, "create_connection", lambda *a, **k: fake)
    reply = dnsq._query_tcp("127.0.0.1", packet, 1.0)
    assert fake.sent[:2] == struct.pack(">H", len(packet))
    assert fake.sent[2:] == packet
    assert reply == payload


def test_tcp_query_returns_empty_on_a_short_read(monkeypatch):
    fake = _FakeSocket(b"")
    monkeypatch.setattr(dnsq.socket, "create_connection", lambda *a, **k: fake)
    assert dnsq._query_tcp("127.0.0.1", b"\x00" * 12, 1.0) == b""


def test_the_truncation_flag_is_the_rfc_value():
    assert dnsq._FLAG_TC == 0x0200