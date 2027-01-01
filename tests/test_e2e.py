"""End-to-end: a deliberately flawed site, served locally, scanned for real.

The fixture server answers just enough to exercise the crawl, the header checks,
the sensitive-file probe, and the report writers. It is intentionally hostile in
ways the checks are designed to notice - and clean in ways they must not flag.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.registry import select

INDEX = """<!doctype html>
<html>
<head><title>fixture</title>
<script src="http://cdn.fixture.test/x.js"></script>
</head>
<body>
<!-- TODO: remove the debug endpoint before launch -->
<a href="/page2">page two</a>
<form action="/login" method="post">
  <input name="username">
  <input name="password" type="password">
</form>
</body>
</html>
"""

PAGE2 = """<!doctype html><html><body><h1>page two</h1></body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence
        pass

    def _send(self, status: int, body: str, headers: dict[str, str] | None = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        if path == "/":
            self._send(200, INDEX, {"Set-Cookie": "sid=abc123; Path=/", "Server": "Fixture/1.2.3"})
        elif path == "/page2":
            self._send(200, PAGE2)
        elif path == "/.env":
            self._send(200, "APP_KEY=base64:Zm9v\nDB_PASSWORD=hunter2\n", {})
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /backup\n", {})
        elif path.startswith("/echo"):
            value = self.path.partition("=")[2] or "nothing"
            self._send(200, f"<html><body><p>{value}</p></body></html>")
        else:
            self._send(404, "<html><body>not found</body></html>")

    def do_POST(self) -> None:  # noqa: N802
        self._send(200, "<html><body>ok</body></html>")


@pytest.fixture(scope="module")
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


# --------------------------------------------------------------------------- #


def test_scan_finds_expected_issues(site):
    config = ScanConfig(
        targets=[site],
        rate=0,
        concurrency=4,
        max_pages=6,
        max_depth=2,
        min_severity="info",
        verify_tls=False,
        formats=["json"],
    )
    checks = select(config)
    engine = ScanEngine(config, checks=checks)
    result = run(engine.scan(site))

    assert result.stats.requests > 0
    assert result.stats.pages >= 1
    assert not result.stats.check_errors, f"check errors: {result.errors}"

    ids = {f.check_id for f in result.findings}

    # must find: no CSP / no XFO / no nosniff / leaked .env / robots disclosure
    assert "LH-HDR-003" in ids, "missing CSP should be reported"
    assert "LH-HDR-005" in ids, "missing clickjacking protection should be reported"
    assert "LH-HDR-006" in ids, "missing nosniff should be reported"
    assert "LH-FIL-001" in ids, "exposed .env should be reported"

    fil = [f for f in result.findings if f.check_id == "LH-FIL-001"]
    assert any(".env" in f.url for f in fil)
    env_finding = next(f for f in fil if ".env" in f.url)
    assert env_finding.confidence.name == "CONFIRMED"

    # must NOT find: TLS findings on a plain-http target
    assert "LH-TLS-001" not in ids


def test_crawl_follows_links(site):
    config = ScanConfig(
        targets=[site], rate=0, concurrency=4, max_pages=6, max_depth=2,
        min_severity="info", formats=[],
    )
    result = run(ScanEngine(config, checks=select(config)).scan(site))
    assert result.stats.pages >= 2, "crawler should have reached /page2"


def test_result_serialises_and_writes(site, tmp_path):
    config = ScanConfig(
        targets=[site], rate=0, concurrency=2, max_pages=3, max_depth=1,
        min_severity="info", formats=["json", "sarif", "markdown", "html"],
        output_dir=str(tmp_path),
    )
    result = run(ScanEngine(config, checks=select(config)).scan(site))

    from lowhunt.report import write_all

    written = write_all(result, config.formats, str(tmp_path), "e2e")
    assert len(written) == 4
    payload = json.loads(open(written[0], encoding="utf-8").read())
    assert payload["target"]["host"] == "127.0.0.1"
    assert isinstance(payload["findings"], list)


def test_min_severity_filters_output(site):
    config = ScanConfig(
        targets=[site], rate=0, concurrency=2, max_pages=2, max_depth=1,
        min_severity="medium", formats=[],
    )
    result = run(ScanEngine(config, checks=select(config)).scan(site))
    from lowhunt.models import Severity

    assert all(f.severity.value >= Severity.MEDIUM.value for f in result.findings)


def test_scan_is_repeatable(site):
    config = ScanConfig(
        targets=[site], rate=0, concurrency=2, max_pages=2, max_depth=1,
        min_severity="info", formats=[],
    )
    first = run(ScanEngine(config, checks=select(config)).scan(site))
    second = run(ScanEngine(config, checks=select(config)).scan(site))
    assert {f.fingerprint for f in first.findings} == {f.fingerprint for f in second.findings}
