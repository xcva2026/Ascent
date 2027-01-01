"""WebSocket origin check: the handshake is the whole probe."""

from __future__ import annotations

import socket
import threading

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.websocket import WebSocketOriginCheck, candidates, handshake
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"


def test_the_check_declares_its_identity() -> None:
    assert WebSocketOriginCheck.meta.id == "LH-WS-001"
    assert WebSocketOriginCheck.meta.severity is Severity.MEDIUM


def test_an_absolute_literal_is_used_as_is() -> None:
    assert candidates('new WebSocket("ws://chat.example/socket")', SITE + "/p",
                      ) == ["ws://chat.example/socket"]


def test_a_bare_path_is_resolved_against_the_page() -> None:
    assert candidates("new WebSocket('/live')", SITE + "/p") == [
        "wss://app.example.com/live"]


def test_the_location_host_form_resolves_too() -> None:
    script = 'var s = new WebSocket("wss://" + location.host + "/chat");'
    assert candidates(script, SITE + "/p") == ["wss://app.example.com/chat"]


def test_a_script_without_a_socket_yields_nothing() -> None:
    assert candidates("var x = 1;", SITE + "/p") == []


class SocketServer:
    """A one-shot listener that answers the upgrade with a fixed status."""

    def __init__(self, status: int = 101) -> None:
        self.status = status
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.seen = b""

    def __enter__(self):
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        return self

    def _serve(self) -> None:
        conn, _ = self.sock.accept()
        try:
            self.seen = conn.recv(4096)
            reason = "Switching Protocols" if self.status == 101 else "Forbidden"
            conn.sendall(("HTTP/1.1 %d %s\r\n\r\n" % (self.status, reason))
                         .encode("ascii"))
        finally:
            conn.close()

    def __exit__(self, *exc):
        self.sock.close()
        return False


def test_the_handshake_sends_a_foreign_origin() -> None:
    with SocketServer(101) as server:
        status, _head = handshake("ws://127.0.0.1:%d/ws" % server.port,
                                  "https://evil.example")
    assert status == 101
    assert b"Origin: https://evil.example" in server.seen
    assert b"Upgrade: websocket" in server.seen


def test_a_refused_upgrade_reports_nothing() -> None:
    with SocketServer(403) as server:
        status, _head = handshake("ws://127.0.0.1:%d/ws" % server.port,
                                  "https://evil.example")
    assert status == 403


def scan(scripts, site: str):
    url = site + "/page"
    observation = Observation(
        url=url,
        snapshot=make_snapshot(url=url, body="<html><body>x</body></html>",
                               headers={"Content-Type": "text/html"}),
        inline_js=tuple(scripts),
    )
    target = Target.parse(site)
    ctx = CheckContext(ScanConfig(targets=[site], rate=0),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(WebSocketOriginCheck().run(ctx, observation))


def test_an_accepted_foreign_origin_is_a_finding() -> None:
    with SocketServer(101) as server:
        site = "http://127.0.0.1:%d" % server.port
        findings = scan(['new WebSocket("/ws")'], site)
    assert findings, "the upgrade was accepted with a foreign Origin"
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "foreign Origin" in findings[0].title


def test_a_page_without_a_socket_is_not_probed() -> None:
    assert scan(["var x = 1;"], SITE) == []
