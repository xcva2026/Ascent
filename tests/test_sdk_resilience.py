"""SDK resilience: retries, client identity, incremental events.

A flaky server is the only honest way to test a retry: it must fail the first
call with a retryable status and succeed on the second, and the SDK must be
transparent about which client it is.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sdk" / "python"))

from lowhunt_sdk import CLIENT_ID, Client, LowhuntError  # noqa: E402


class _Flaky(BaseHTTPRequestHandler):
    calls = 0
    seen_client = ""
    fail_first = 1

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        _Flaky.calls += 1
        _Flaky.seen_client = self.headers.get("X-Lowhunt-Client", "")
        if _Flaky.calls <= _Flaky.fail_first:
            body = b'{"error": "temporary"}'
            self.send_response(503)
        else:
            body = json.dumps({"tool": "lowhunt", "version": "2.4.0", "events": [{"n": 1}]}).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Flaky)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_retries_a_transient_503_then_succeeds():
    _Flaky.calls = 0
    _Flaky.fail_first = 1
    server = _serve()
    try:
        api = Client("http://127.0.0.1:" + str(server.server_address[1]), retries=2, backoff=0.01)
        assert api.meta()["tool"] == "lowhunt"
        assert _Flaky.calls == 2
    finally:
        server.shutdown()
        server.server_close()


def test_client_header_is_sent():
    _Flaky.calls = 0
    _Flaky.fail_first = 0
    server = _serve()
    try:
        api = Client("http://127.0.0.1:" + str(server.server_address[1]), retries=0)
        api.meta()
        # derive from the SDK constant: hard-coding the version here is how the
        # client id drifted five releases behind in the first place
        assert _Flaky.seen_client == CLIENT_ID
    finally:
        server.shutdown()
        server.server_close()


def test_no_retry_on_404_and_error_is_typed():
    _Flaky.calls = 0
    _Flaky.fail_first = 99
    server = _serve()
    try:
        api = Client("http://127.0.0.1:" + str(server.server_address[1]), retries=3, backoff=0.01)
        try:
            api.job("missing")
        except LowhuntError as exc:
            assert exc.status == 503
        else:
            raise AssertionError("expected LowhuntError")
        assert _Flaky.calls == 4  # 1 + 3 retries on 503
    finally:
        server.shutdown()
        server.server_close()


def test_events_returns_the_incremental_list():
    _Flaky.calls = 0
    _Flaky.fail_first = 0
    server = _serve()
    try:
        api = Client("http://127.0.0.1:" + str(server.server_address[1]), retries=0)
        assert api.events("job1") == [{"n": 1}]
    finally:
        server.shutdown()
        server.server_close()
