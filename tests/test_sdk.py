"""SDK contract tests: OpenAPI coverage and a real client round trip."""

from __future__ import annotations

import pathlib
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lowhunt.webui.server import Api, Handler

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk" / "python"))
from lowhunt_sdk import Client, LowhuntError


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):
        body = "<html><body><h1>sdk fixture</h1><a href='/p2'>p2</a></body></html>"
        raw = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture()
def console(tmp_path):
    api = Api(str(tmp_path))
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Bound", (Handler,), {"api": api}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield "http://127.0.0.1:" + str(port)
    server.shutdown()
    server.server_close()


@pytest.fixture()
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield "http://127.0.0.1:" + str(port)
    server.shutdown()
    server.server_close()


def test_openapi_document_covers_every_route():
    import yaml

    spec = yaml.safe_load((ROOT / "api" / "openapi.yaml").read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.")
    for route in ("/api/v1/meta", "/api/v1/checks", "/api/v1/jobs",
                  "/api/v1/history", "/api/v1/diff", "/api/v1/file"):
        assert route in spec["paths"], route
    assert spec["components"]["securitySchemes"]["token"]["name"] == "X-Lowhunt-Token"


def test_python_client_round_trip(console, site):
    with Client(console) as api:
        assert api.meta()["version"]
        assert len(api.checks()) >= 60
        job = api.start(site, {"concurrency": 2, "rate": 0, "max_pages": 2, "max_depth": 1})
        snapshot = api.wait(job, timeout=60)
        assert snapshot["status"] == "done", snapshot.get("error")
        assert isinstance(api.findings(job), list)
        assert api.history()


def test_python_client_surfaces_api_errors(console):
    with Client(console) as api:
        with pytest.raises(LowhuntError) as exc:
            api.history_one("doesnotexist")
        assert exc.value.status == 404


def test_javascript_client_has_the_expected_surface():
    source = (ROOT / "sdk" / "javascript" / "lowhunt.mjs").read_text(encoding="utf-8")
    assert "export class Client" in source
    assert "export default Client" in source
    assert "X-Lowhunt-Token" in source
    assert source.count("{") == source.count("}")
