"""The CDP WebSocket codec: masked frames out, unmasked frames in (A5)."""

from __future__ import annotations

import json
import socket
import struct

import pytest

from lowhunt.browser import cdp


def test_a_client_frame_is_masked_and_round_trips():
    wire = cdp.frame(b"hi")
    assert wire[0] == 0x81                      # FIN + text
    assert wire[1] & 0x80                       # masked
    assert cdp.unmask(wire[6:], wire[2:6]) == b"hi"


def test_the_three_length_forms():
    short = cdp.frame(b"x" * 10)
    medium = cdp.frame(b"x" * 200)
    long = cdp.frame(b"x" * 70000)
    assert short[1] & 0x7F == 10
    assert medium[1] & 0x7F == 126 and struct.unpack("!H", medium[2:4])[0] == 200
    assert long[1] & 0x7F == 127 and struct.unpack("!Q", long[2:10])[0] == 70000


def test_read_message_decodes_a_server_frame():
    left, right = socket.socketpair()
    try:
        payload = json.dumps({"id": 1, "result": {}}).encode()
        right.sendall(bytes([0x81, len(payload)]) + payload)
        assert cdp.read_message(left) == {"id": 1, "result": {}}
    finally:
        left.close()
        right.close()


def test_a_close_frame_raises_instead_of_hanging():
    left, right = socket.socketpair()
    try:
        right.sendall(bytes([0x88, 0]))
        with pytest.raises(ConnectionError):
            cdp.read_message(left)
    finally:
        left.close()
        right.close()


def test_the_client_refuses_a_socket_that_is_not_101():
    left, right = socket.socketpair()
    try:
        right.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        with pytest.raises(ConnectionError):
            cdp.handshake(left, "127.0.0.1", 1, "/devtools/page/x")
    finally:
        left.close()
        right.close()
