"""The raw layer and the three service verdicts."""

from __future__ import annotations

import asyncio
import socket
import threading

from lowhunt import rawhttp, rawservice


def _serve(answers: dict[bytes, bytes]) -> int:
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]

    def loop() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            data = conn.recv(128)
            reply = b""
            for prefix, answer in answers.items():
                if data.startswith(prefix):
                    reply = answer
                    break
            conn.sendall(reply or b"-ERR unknown\r\n")
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def test_http_bytes_can_be_built_with_each_framing() -> None:
    length = rawhttp.http_bytes("GET", "/a", "h", framing="length")
    assert b"Content-Length: 0" in length and b"Transfer-Encoding" not in length
    chunked = rawhttp.http_bytes("POST", "/", "h", body=b"abc", framing="chunked")
    assert b"Transfer-Encoding: chunked" in chunked and b"3\r\nabc\r\n0\r\n" in chunked
    both = rawhttp.http_bytes("POST", "/", "h", body=b"abc", framing="both")
    assert b"Content-Length: 3" in both and b"chunked" in both


def test_parse_keeps_status_headers_and_body() -> None:
    response = rawhttp.parse(b"HTTP/1.1 204 No Content\r\nX-Thing: 1\r\n\r\n")
    assert response.status.startswith("HTTP/1.1 204")
    assert response.header("x-thing") == "1"
    assert response.body == b""


def test_a_non_http_answer_is_kept_verbatim() -> None:
    response = rawhttp.parse(b"+PONG\r\n")
    assert response.status == ""
    assert response.raw == b"+PONG\r\n"


def test_a_closed_port_is_reported_not_raised() -> None:
    response = asyncio.run(rawhttp.exchange("127.0.0.1", 9, b"x", timeout=0.5))
    assert response.ok is False
    assert response.error


def test_redis_without_auth_is_a_clear_verdict() -> None:
    port = _serve({b"PING": b"+PONG\r\n"})
    verdict = asyncio.run(rawservice.probe("127.0.0.1", port, "redis"))
    assert verdict.state == "no-auth"
    assert verdict.exposed is True


def test_redis_asking_for_a_password_is_not_exposure() -> None:
    port = _serve({b"PING": b"-NOAUTH Authentication required.\r\n"})
    verdict = asyncio.run(rawservice.probe("127.0.0.1", port, "redis"))
    assert verdict.state == "auth-required"
    assert verdict.exposed is False


def test_memcached_version_proves_it_answered() -> None:
    port = _serve({b"version": b"VERSION 1.6.21\r\n"})
    verdict = asyncio.run(rawservice.probe("127.0.0.1", port, "memcached"))
    assert verdict.state == "no-auth"


def test_something_that_says_nothing_is_unknown_not_exposed() -> None:
    port = _serve({b"PING": b"???"})
    verdict = asyncio.run(rawservice.probe("127.0.0.1", port, "redis"))
    assert verdict.state == "unknown"
    assert verdict.exposed is False


def test_a_service_without_a_handshake_is_not_probed_blindly() -> None:
    verdict = asyncio.run(rawservice.probe("127.0.0.1", 1234, "telnet"))
    assert verdict.state == "unknown"
    assert "no native handshake" in verdict.evidence
