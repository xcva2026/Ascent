"""HANDOVER 4.1: does the Go path send a scheme: payload as faithfully as Python?

The Python transport needed a raw http.client fallback because httpx refuses a
query value like javascript:alert(1) before the request leaves the process
(MEMORY 77/79). The sidecar has its own sender, so the same payload was never
tested through --transport go - which is exactly the kind of blind spot that
leaves two transports quietly disagreeing.

Measured 2026-12-05: net/http sends both javascript: and data: verbatim, so the
sidecar needs no fallback. This test keeps it that way.
"""

from __future__ import annotations

import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.gotransport import GoTransport, find_binary

CANDIDATES = (
    os.environ.get("LOWHUNT_GOTP", ""),
    str(Path(__file__).resolve().parent.parent / "gotp.exe"),
)


def _sidecar() -> str | None:
    for candidate in CANDIDATES:
        if candidate and Path(candidate).is_file():
            return candidate
    return find_binary() or None


SIDECAR = _sidecar()
needs_sidecar = pytest.mark.skipif(SIDECAR is None, reason="Go sidecar not built")

PAYLOADS = (
    ("javascript:alert(1)", "javascript:"),
    ("data:text/html,x", "data:"),
)


class Jump(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        target = ""
        if "?" in self.path:
            for part in self.path.split("?", 1)[1].split("&"):
                if part.startswith("to="):
                    target = part[3:]
        body = b"<html><body>jumped</body></html>"
        self.send_response(302)
        self.send_header("Location", target)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@needs_sidecar
def test_sidecar_sends_scheme_payloads_verbatim():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Jump)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        async def scenario():
            transport = GoTransport(
                ScanConfig(targets=[site], rate=0, max_requests=50), "127.0.0.1",
                binary=SIDECAR,
            )
            await transport.start()
            try:
                seen = {}
                for payload, _label in PAYLOADS:
                    snap = await transport.get(
                        site + "/jump?to=" + payload, cache=False)
                    assert snap is not None and not snap.error, payload
                    seen[payload] = (snap.status, snap.header("location"))
                return seen
            finally:
                await transport.aclose()

        seen = run(scenario())
    finally:
        server.shutdown()

    for payload, label in PAYLOADS:
        status, location = seen[payload]
        assert status == 302, "%s payload did not reach the server" % label
        assert location == payload, "%s was rewritten to %r" % (label, location)
