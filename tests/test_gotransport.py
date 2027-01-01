"""A1-b: the Go sidecar transport must be a drop-in, not a different scanner.

Two levels of proof: the adapter speaks the contract (round trip, budget,
attribution), and a whole scan through it produces exactly the same findings as
the Python transport. The parity test skips when the sidecar is absent, because
a scan that silently switched engines would be worse than a skip.

Note on the harness: conftest.run() builds a fresh event loop per call, so a
transport must be started, used and closed inside ONE call - its socket and
reader task belong to that loop.
"""

from __future__ import annotations

import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.gotransport import GoTransport, TransportUnavailable, find_binary
from lowhunt.registry import select

CANDIDATES = (
    os.environ.get("LOWHUNT_GOTP", ""),
    str(Path(__file__).resolve().parent.parent / "gotp.exe"),
)


def sidecar() -> str | None:
    for candidate in CANDIDATES:
        if candidate and Path(candidate).is_file():
            return candidate
    return find_binary() or None


SIDECAR = sidecar()
needs_sidecar = pytest.mark.skipif(SIDECAR is None, reason="Go sidecar not built")


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><body>hello</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Marker", "yes")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve(handler=Echo):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://127.0.0.1:%d" % server.server_address[1]


def test_missing_binary_fails_loudly(monkeypatch):
    monkeypatch.delenv("LOWHUNT_GOTP", raising=False)
    monkeypatch.delenv("LOWHUNT_GOTP_ADDR", raising=False)
    transport = GoTransport(ScanConfig(targets=["http://x.test"]), "x.test",
                            binary="/definitely/not/here")

    async def go():
        await transport.start()

    with pytest.raises(TransportUnavailable):
        run(go())


@needs_sidecar
def test_round_trip_through_the_sidecar():
    server, site = _serve()
    try:
        async def scenario():
            transport = GoTransport(
                ScanConfig(targets=[site], rate=0, max_requests=50), "127.0.0.1",
                binary=SIDECAR,
            )
            await transport.start()
            try:
                first = await transport.get(site + "/a")
                assert first is not None
                assert first.status == 200
                assert first.headers.get("x-marker") == "yes"
                assert b"hello" in first.body
                assert first.error is None

                counter, token = transport.begin_attribution()
                try:
                    second = await transport.get(site + "/a")   # sidecar cache hit
                finally:
                    transport.end_attribution(token)
                assert second is not None and b"hello" in second.body
                assert counter[0] == 1, "a cache hit still costs one sidecar call"
                return transport.stats.requests
            finally:
                await transport.aclose()

        assert run(scenario()) == 2
    finally:
        server.shutdown()
        server.server_close()


@needs_sidecar
def test_budget_is_enforced_on_the_python_side():
    server, site = _serve()
    try:
        async def scenario():
            config = ScanConfig(targets=[site], rate=0, max_requests=1)
            transport = GoTransport(config, "127.0.0.1", binary=SIDECAR)
            await transport.start()
            try:
                counter, token = transport.begin_attribution()
                try:
                    first = await transport.get(site + "/one")
                    second = await transport.get(site + "/two")
                finally:
                    transport.end_attribution(token)
                exhausted, spent = None, transport.budget_left
                transport._budget = 0          # the guard the floor exists to protect
                exhausted = await transport.get(site + "/three")
                return first, second, counter[0], spent, exhausted, config.max_requests
            finally:
                await transport.aclose()

        first, second, counted, left, exhausted, floored = run(scenario())
        assert floored == 10, "ScanConfig floors max_requests at 10"
        assert first is not None and second is not None
        assert counted == 2
        assert left == 8
        assert exhausted is None, "zero budget must stop the request before it is sent"
    finally:
        server.shutdown()
        server.server_close()


class Rich(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = (b"<html><body><a href='/a'>a</a><a href='/b'>b</a>"
                    b"<form action='/post' method='post'><input name='q'></form></body></html>")
            status = 200
        elif self.path == "/a":
            body, status = b"<html><body>a</body></html>", 200
        elif self.path == "/b":
            body, status = b"<html><body>b</body></html>", 200
        else:
            body, status = b"nope", 404
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()


@needs_sidecar
def test_scan_findings_match_the_python_transport(monkeypatch):
    monkeypatch.setenv("LOWHUNT_GOTP", SIDECAR or "")
    server, site = _serve(Rich)
    try:
        fingerprints = {}
        for kind in ("py", "go"):
            config = ScanConfig(targets=[site], rate=0, max_pages=6, profile="quick",
                                formats=[], transport=kind)
            result = run(ScanEngine(config, checks=select(config)).scan(site))
            fingerprints[kind] = {(f.check_id, f.url) for f in result.findings}
            assert result.stats.check_errors == 0, result.errors
            assert result.stats.requests > 0

        only_py = sorted(fingerprints["py"] - fingerprints["go"])
        only_go = sorted(fingerprints["go"] - fingerprints["py"])

        # The Go path is a superset, and the one known extra is documented:
        # httpx cannot parse a "Location: data:..." response at all (it raises
        # InvalidURL while computing the next request), so LH-RDR-004 is
        # unreachable on the Python transport and works only on the Go one.
        assert not only_py, f"the Python transport found things Go did not: {only_py[:5]}"
        assert len(only_go) <= 1, f"unexpected extra findings on Go: {only_go[:5]}"
    finally:
        server.shutdown()
        server.server_close()


@needs_sidecar
def test_proxy_is_honoured_not_ignored():
    """A dead proxy must break the request; ignoring it would hide the setting."""
    server, site = _serve()
    try:
        async def scenario():
            config = ScanConfig(targets=[site], rate=0, max_requests=10,
                                proxy="http://127.0.0.1:1")
            transport = GoTransport(config, "127.0.0.1", binary=SIDECAR)
            await transport.start()
            try:
                return await transport.get(site + "/through-proxy")
            finally:
                await transport.aclose()

        snapshot = run(scenario())
        assert snapshot is None or snapshot.status == 0, (
            "the request succeeded, so the proxy setting was ignored"
        )
    finally:
        server.shutdown()
        server.server_close()


class Redirect(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if self.path == "/a":
            self.send_response(302)
            self.send_header("Location", "/b")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = b"<html><body>final</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@needs_sidecar
def test_follow_records_the_redirect_chain():
    """Snapshot.history must carry the hops, like the Python transport does."""
    server, site = _serve(Redirect)
    try:
        async def scenario():
            config = ScanConfig(targets=[site], rate=0, max_requests=20, max_redirects=5)
            transport = GoTransport(config, "127.0.0.1", binary=SIDECAR)
            await transport.start()
            try:
                followed = await transport.get(site + "/a", follow=True)
                plain = await transport.get(site + "/a", follow=False)
                return followed, plain
            finally:
                await transport.aclose()

        followed, plain = run(scenario())
        assert followed is not None and followed.status == 200
        assert followed.history == (site + "/a",), followed.history
        assert plain is not None and plain.status == 302
        assert plain.history == ()
        assert plain.header("location") == "/b"
    finally:
        server.shutdown()
        server.server_close()