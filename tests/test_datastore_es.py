"""Elasticsearch and MongoDB: what the datastore check can and cannot say."""

from __future__ import annotations

import asyncio
import json
import socket
import threading

from lowhunt import rawservice
from lowhunt.checks.datastore import probe_finding
from lowhunt.engine import DATASTORE_PORTS, datastore_check_services


def _serve(body: bytes, status: bytes = b"200 OK") -> int:
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    port = server.getsockname()[1]
    CRLF = bytes([13, 10])

    def loop() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.recv(256)
            head = (b"HTTP/1.1 " + status + CRLF
                    + b"Content-Type: application/json" + CRLF
                    + b"Content-Length: " + str(len(body)).encode() + CRLF + CRLF)
            conn.sendall(head + body)
            conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return port


def test_an_open_elasticsearch_becomes_a_finding() -> None:
    body = json.dumps({"cluster_name": "prod", "tagline": "You Know, for Search"}).encode()
    port = _serve(body)
    verdict = asyncio.run(rawservice.probe("127.0.0.1", port, "elasticsearch"))
    assert verdict.state == "no-auth"
    finding = asyncio.run(probe_finding("127.0.0.1", port, "elasticsearch"))
    assert finding is not None
    assert "ELASTICSEARCH" in finding.title


def test_a_secured_elasticsearch_is_not_a_finding() -> None:
    body = json.dumps({"error": "missing authentication credentials"}).encode()
    port = _serve(body, b"401 Unauthorized")
    verdict = asyncio.run(rawservice.probe("127.0.0.1", port, "elasticsearch"))
    assert verdict.state == "auth-required"
    assert asyncio.run(probe_finding("127.0.0.1", port, "elasticsearch")) is None


def test_port_9200_is_mapped_and_probeable() -> None:
    assert DATASTORE_PORTS[9200] == "elasticsearch"
    assert "elasticsearch" in datastore_check_services()


def test_mongodb_is_not_probed_blindly() -> None:
    """No handshake implemented means "nothing to say", not "not vulnerable"."""
    verdict = asyncio.run(rawservice.probe("127.0.0.1", 27017, "mongodb"))
    assert verdict.state == "unknown"
    assert "no native handshake" in verdict.evidence
