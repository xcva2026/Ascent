"""Web console: config mapping, job lifecycle, HTTP routing.

The API is exercised through the real HTTP handler on a loopback port, because
the interesting failures (chunked bodies, missing Content-Length, path traversal)
only exist at the socket. Job lifecycle runs a real scan against a local fixture -
a mocked engine would not catch the wiring mistakes this module is prone to.
"""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lowhunt.webui.jobs import JobError, JobManager, normalise_targets
from lowhunt.webui.server import Api, Handler, build_config

INDEX = """<!doctype html><html><head><title>ui fixture</title></head>
<body><a href="/page2">next</a></body></html>"""


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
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
        if self.path.split("?")[0] == "/page2":
            self._send(200, "<html><body>page two</body></html>")
        else:
            self._send(200, INDEX)


@pytest.fixture(scope="module")
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield f"http://127.0.0.1:{port}"
    server.shutdown()
    server.server_close()


@pytest.fixture()
def console(tmp_path):
    api = Api(str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Handler,), {"api": api}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield "http://127.0.0.1:" + str(port), api, tmp_path
    server.shutdown()
    server.server_close()


def get(url: str) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=15) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def post(url: str, payload: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode() or "{}")


# --------------------------------------------------------------------------- #
# input handling
# --------------------------------------------------------------------------- #


def test_targets_accept_a_textarea_blob():
    assert normalise_targets("example.com\nhttps://other.test\n") == [
        "https://example.com", "https://other.test",
    ]


def test_targets_autofill_http_for_loopback():
    assert normalise_targets("127.0.0.1:8900") == ["http://127.0.0.1:8900"]
    assert normalise_targets("10.0.0.5") == ["http://10.0.0.5"]


def test_targets_deduplicate_and_skip_comments():
    assert normalise_targets("# note\nexample.com\nexample.com,other.test") == [
        "https://example.com", "https://other.test",
    ]


def test_config_clamps_dangerous_values():
    config = build_config({"concurrency": 999, "rate": -5, "max_pages": 10 ** 9})
    assert config.concurrency == 40
    assert config.rate == 0
    assert config.max_pages == 2000


def test_config_parses_cookies_and_headers():
    config = build_config({"cookies": "sid=abc; theme=dark", "headers": "Authorization: Bearer x"})
    assert config.cookies == {"sid": "abc", "theme": "dark"}
    assert config.extra_headers == {"Authorization": "Bearer x"}


def test_config_evidence_flag_is_honoured():
    assert build_config({"include_evidence": False}).include_evidence is False


# --------------------------------------------------------------------------- #
# read-only endpoints
# --------------------------------------------------------------------------- #


def test_meta_and_checks_are_served(console):
    base, _, _ = console
    status, body = get(base + "/api/v1/meta")
    assert status == 200
    meta = json.loads(body)
    assert meta["tool"] == "lowhunt"
    assert meta["checks"] >= 50

    status, body = get(base + "/api/v1/checks")
    checks = json.loads(body)["checks"]
    ids = {row["id"] for row in checks}
    assert "LH-CKI-005" in ids
    assert checks[0]["name_zh"]


def test_index_and_static_assets_are_served(console):
    base, _, _ = console
    status, body = get(base + "/")
    assert status == 200 and b"LOWHUNT" in body
    status, body = get(base + "/static/app.css")
    assert status == 200 and len(body) > 2000
    status, _ = get(base + "/static/../server.py")
    assert status == 404


def test_unknown_endpoint_is_json_404(console):
    base, _, _ = console
    status, body = get(base + "/api/v1/nope")
    assert status == 404
    assert "error" in json.loads(body)


def test_file_endpoint_refuses_to_escape_its_directory(console):
    base, _, tmp_path = console
    (tmp_path / "report.json").write_text("{}", encoding="utf-8")
    status, _ = get(base + "/api/v1/file?path=" + urllib.parse.quote(str(tmp_path / "report.json")))
    assert status == 200
    status, _ = get(base + "/api/v1/file?path=" + urllib.parse.quote("../../etc/passwd"))
    assert status == 404


def test_job_creation_rejects_an_empty_target(console):
    base, _, _ = console
    status, body = post(base + "/api/v1/jobs", {"targets": "  "})
    assert status == 400
    assert "target" in body["error"]


def test_job_creation_rejects_unknown_check(console):
    base, _, _ = console
    status, body = post(base + "/api/v1/jobs", {"targets": "example.com", "checks": ["LH-NOPE-999"]})
    assert status == 400


def test_cancelling_an_unknown_job_is_a_conflict(console):
    base, _, _ = console
    status, body = post(base + "/api/v1/jobs/deadbeef/cancel", {})
    assert status == 409


# --------------------------------------------------------------------------- #
# a real scan
# --------------------------------------------------------------------------- #


def test_job_runs_a_real_scan_and_stores_history(console, site):
    base, api, tmp_path = console
    status, created = post(base + "/api/v1/jobs", {
        "targets": site,
        "options": {"concurrency": 3, "rate": 0, "max_pages": 4, "max_depth": 2,
                    "min_severity": "info", "include_evidence": True},
    })
    assert status == 202, created
    job_id = created["id"]

    deadline = time.time() + 60
    snapshot = {}
    while time.time() < deadline:
        snapshot = json.loads(get(base + "/api/v1/jobs/" + job_id + "?since=0")[1])
        if snapshot["status"] in ("done", "error", "cancelled"):
            break
        time.sleep(0.3)

    assert snapshot["status"] == "done", snapshot.get("error")
    assert snapshot["results"], "finished job should expose its results"
    result = snapshot["results"][0]
    assert result["target"]["host"] == "127.0.0.1"
    assert result["findings"], "fixture has missing headers, so findings are expected"
    assert snapshot["reports"], "reports should be written to the output dir"

    status, raw = get(base + "/api/v1/history")
    rows = json.loads(raw)["history"]
    assert any(row["id"] == job_id for row in rows)

    status, raw = get(base + "/api/v1/history/" + job_id)
    stored = json.loads(raw)
    assert stored["detail"], "history detail should carry the findings"

    for path in snapshot["reports"]:
        assert str(tmp_path) in path


def test_evidence_flag_removes_excerpts_from_the_api_payload(console, site):
    base, _, _ = console
    status, created = post(base + "/api/v1/jobs", {
        "targets": site,
        "options": {"concurrency": 2, "rate": 0, "max_pages": 2, "max_depth": 1,
                    "min_severity": "info", "include_evidence": False},
    })
    assert status == 202
    job_id = created["id"]
    deadline = time.time() + 60
    snapshot = {}
    while time.time() < deadline:
        snapshot = json.loads(get(base + "/api/v1/jobs/" + job_id + "?since=0")[1])
        if snapshot["status"] in ("done", "error"):
            break
        time.sleep(0.3)
    assert snapshot["status"] == "done"
    findings = snapshot["results"][0]["findings"]
    assert findings
    assert all("evidence" not in finding for finding in findings)


def test_abandoned_connections_do_not_log_tracebacks(console):
    """Browsers open and drop sockets constantly; a traceback per event reads as
    a broken server in an IDE console."""
    import contextlib
    import io
    import socket

    base, _, _ = console
    port = int(base.rsplit(":", 1)[1])
    buffer = io.StringIO()
    with contextlib.redirect_stderr(buffer):
        for _ in range(12):
            sock = socket.create_connection(("127.0.0.1", port), timeout=2)
            sock.sendall(b"GET /api/v1/meta HTTP/1.1\r\nHost: x\r\n")
            sock.close()
        time.sleep(0.4)
    status, _ = get(base + "/api/v1/meta")
    assert status == 200
    assert "Traceback" not in buffer.getvalue()


def test_manager_reports_missing_targets_as_an_error(tmp_path):
    manager = JobManager(str(tmp_path))
    with pytest.raises(JobError):
        manager.create([], {}, build_config({}), [])


def test_profile_option_reaches_the_config():
    """The console has a profile selector; it used to be decoration."""
    assert build_config({"profile": "quick"}).profile == "quick"
    assert build_config({"profile": "standard"}).profile == "standard"
    assert build_config({}).profile == "full"
    assert build_config({"profile": "../../etc"}).profile == "full"


def test_repro_returns_a_curl_for_a_stored_finding(console, site):
    """`/api/v1/repro` used to index the result list itself, so every field came
    back empty and the drawer's "build curl" produced nothing."""
    base, _, _ = console
    status, created = post(base + "/api/v1/jobs", {
        "targets": site,
        "options": {"profile": "quick", "concurrency": 2, "rate": 0, "max_pages": 2,
                    "max_depth": 1, "min_severity": "info", "include_evidence": True},
    })
    assert status == 202, created
    job_id = created["id"]
    deadline = time.time() + 60
    snapshot = {}
    while time.time() < deadline:
        snapshot = json.loads(get(base + "/api/v1/jobs/" + job_id + "?since=0")[1])
        if snapshot["status"] in ("done", "error"):
            break
        time.sleep(0.3)
    assert snapshot["status"] == "done", snapshot.get("error")
    first = snapshot["results"][0]["findings"][0]

    status, raw = get(base + "/api/v1/repro/" + job_id + "?i=0")
    assert status == 200, raw
    payload = json.loads(raw)
    assert payload["check"] == first["check"]
    assert payload["url"] == first["url"]
    assert payload["command"].startswith("curl ")
    assert payload["method"] in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS")

    status, _ = get(base + "/api/v1/repro/" + job_id + "?i=9999")
    assert status == 404
    status, _ = get(base + "/api/v1/repro/nosuchjob?i=0")
    assert status == 404

    # before the run has been reaped into history, the report is served from
    # the live job instead of answering 404
    status, body = get(base + "/api/v1/report/" + job_id + "?fmt=json")
    assert status == 200
    assert json.loads(body)["target"]["host"] == "127.0.0.1"

    # before the run has been reaped into history, the report is served from
    # the live job instead of answering 404
    status, body = get(base + "/api/v1/report/" + job_id + "?fmt=json")
    assert status == 200
    assert json.loads(body)["target"]["host"] == "127.0.0.1"


def test_repro_returns_a_curl_for_a_stored_finding(console, site):
    """`/api/v1/repro` used to index the result list itself, so every field came
    back empty and the drawer's "build curl" produced nothing."""
    base, _, _ = console
    status, created = post(base + "/api/v1/jobs", {
        "targets": site,
        "options": {"profile": "quick", "concurrency": 2, "rate": 0, "max_pages": 2,
                    "max_depth": 1, "min_severity": "info", "include_evidence": True},
    })
    assert status == 202, created
    job_id = created["id"]
    deadline = time.time() + 60
    snapshot = {}
    while time.time() < deadline:
        snapshot = json.loads(get(base + "/api/v1/jobs/" + job_id + "?since=0")[1])
        if snapshot["status"] in ("done", "error"):
            break
        time.sleep(0.3)
    assert snapshot["status"] == "done", snapshot.get("error")
    first = snapshot["results"][0]["findings"][0]

    status, raw = get(base + "/api/v1/repro/" + job_id + "?i=0")
    assert status == 200, raw
    payload = json.loads(raw)
    assert payload["check"] == first["check"]
    assert payload["url"] == first["url"]
    assert payload["command"].startswith("curl ")
    assert payload["method"] in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS")

    status, _ = get(base + "/api/v1/repro/" + job_id + "?i=9999")
    assert status == 404
    status, _ = get(base + "/api/v1/repro/nosuchjob?i=0")
    assert status == 404

    # before the run has been reaped into history, the report is served from
    # the live job instead of answering 404
    status, body = get(base + "/api/v1/report/" + job_id + "?fmt=json")
    assert status == 200
    assert json.loads(body)["target"]["host"] == "127.0.0.1"

    # before the run has been reaped into history, the report is served from
    # the live job instead of answering 404
    status, body = get(base + "/api/v1/report/" + job_id + "?fmt=json")
    assert status == 200
    assert json.loads(body)["target"]["host"] == "127.0.0.1"
