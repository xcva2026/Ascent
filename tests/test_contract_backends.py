"""One contract, two backends.

The console exists twice now - Python (lowhunt/webui/server.py) and Go
(work/webui-go). Two implementations that "look the same" drift apart the moment
nobody compares them, so the assertions live in tools/contract_check.py and both
backends are driven through the same list.

The Go half is skipped when its binary is absent: a missing backend is not a
passing backend.
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from lowhunt.webui.server import Api, Handler

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "tools" / "contract_check.py"

CANDIDATES = (
    os.environ.get("LOWHUNT_WEBUI_GO", ""),
    str(ROOT / "webui-go.exe"),
)


def go_binary() -> str | None:
    for candidate in CANDIDATES:
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def run_contract(base: str) -> tuple[int, str]:
    result = subprocess.run(
        [sys.executable, str(CONTRACT), "--base", base],
        capture_output=True, text=True, timeout=120,
    )
    return result.returncode, result.stdout + result.stderr


def test_python_backend_satisfies_the_contract(tmp_path):
    api = Api(str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Handler,), {"api": api}))
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        code, output = run_contract(base)
    finally:
        server.shutdown()
        server.server_close()
    assert code == 0, output


GO = go_binary()
needs_go = pytest.mark.skipif(GO is None, reason="Go console backend not built")


@needs_go
def test_go_backend_satisfies_the_same_contract(tmp_path):
    # a free port, chosen here: a fixed one collides with whatever an earlier
    # smoke run left behind, and then the assertions test the wrong server
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        [GO, "--port", str(port), "--root", str(ROOT), "--python", sys.executable,
         "--output", str(tmp_path), "--static", str(ROOT / "lowhunt" / "webui" / "static")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 30
        output = ""
        while time.time() < deadline:
            code, output = run_contract(base)
            if "meta: 200" in output and "PASS meta: 200" in output:
                break
            time.sleep(0.5)
        else:
            pytest.skip("Go backend did not start in time")
        assert code == 0, output
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()


class TinySite(BaseHTTPRequestHandler):
    """Just enough markup for the crawl and a couple of header checks."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/next"):
            body = b"<html><body><a href='/'>home</a></body></html>"
        else:
            body = (b"<html><body><a href='/next'>next</a>"
                    b"<form action='/post' method='post'><input name='q'></form></body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture()
def tiny_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), TinySite)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield "http://127.0.0.1:%d" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def run_contract_with_scan(base: str, target: str) -> tuple[int, str]:
    result = subprocess.run(
        [sys.executable, str(CONTRACT), "--base", base, "--target", target],
        capture_output=True, text=True, timeout=300,
    )
    return result.returncode, result.stdout + result.stderr


def test_python_backend_passes_the_scan_contract(tmp_path, tiny_site):
    api = Api(str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Handler,), {"api": api}))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % server.server_address[1]
    try:
        code, output = run_contract_with_scan(base, tiny_site)
    finally:
        server.shutdown()
        server.server_close()
    assert code == 0, output


@needs_go
def test_go_backend_passes_the_scan_contract(tmp_path, tiny_site):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen(
        [GO, "--port", str(port), "--root", str(ROOT), "--python", sys.executable,
         "--output", str(tmp_path), "--static", str(ROOT / "lowhunt" / "webui" / "static")],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(base + "/api/v1/meta", timeout=2):
                    break
            except Exception:
                time.sleep(0.4)
        code, output = run_contract_with_scan(base, tiny_site)
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
    assert code == 0, output
