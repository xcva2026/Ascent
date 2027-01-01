"""A port number is not a finding; the service's own answer is."""

from __future__ import annotations

import asyncio
import socket
import threading

from lowhunt.checks.datastore import probe_finding
from lowhunt.models import Severity


def _serve(answer: bytes) -> int:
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
            conn.recv(128)
            conn.sendall(answer)
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def test_an_open_redis_becomes_a_high_finding() -> None:
    port = _serve(b"+PONG\r\n")
    finding = asyncio.run(probe_finding("127.0.0.1", port, "redis"))
    assert finding is not None
    assert finding.severity is Severity.HIGH
    assert finding.check_id == "LH-DS-001"
    assert "+PONG" in finding.evidence["response"]


def test_a_redis_that_wants_a_password_is_not_a_finding() -> None:
    port = _serve(b"-NOAUTH Authentication required.\r\n")
    assert asyncio.run(probe_finding("127.0.0.1", port, "redis")) is None


def test_a_silent_service_is_not_a_finding() -> None:
    port = _serve(b"")
    assert asyncio.run(probe_finding("127.0.0.1", port, "redis")) is None


def test_an_open_memcached_becomes_a_finding() -> None:
    port = _serve(b"VERSION 1.6.21\r\n")
    finding = asyncio.run(probe_finding("127.0.0.1", port, "memcached"))
    assert finding is not None
    assert "MEMCACHED" in finding.title


def test_the_evidence_says_how_the_verdict_was_reached() -> None:
    port = _serve(b"+PONG\r\n")
    finding = asyncio.run(probe_finding("127.0.0.1", port, "redis"))
    assert "decided by the reply" in finding.evidence["note"]
    assert finding.meta["state"] == "no-auth"
