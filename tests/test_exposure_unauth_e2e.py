"""A1 end to end: a catalogue row on a real socket, with and without a login.

The unit tests use a fake transport. This one starts the injectable fixture,
logs in for real, and checks that

* the catalogue row fires at HIGH with severity_source=confirmed-anonymous when
  the page answers the same without a session (LH-EXP-004, /grafana/login);
* the properly protected page stays unreported by the auth comparison
  (/account answers 302 to anonymous, so LH-AUT-001 must not fire there);
* without an auth block the same row stays capped - it is a fingerprint, and a
  fingerprint is not a High.
"""

from __future__ import annotations

import pathlib
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.registry import select

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))

from injection_site import Handler as InjectionHandler  # noqa: E402


@pytest.fixture(scope="module")
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), InjectionHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield "http://127.0.0.1:" + str(port)
    server.shutdown()
    server.server_close()


def _scan(site: str, auth: dict) -> object:
    config = ScanConfig(
        targets=[site], rate=0, concurrency=4, max_pages=8, max_depth=2,
        formats=[], min_severity="info", auth=auth,
    )
    return run(ScanEngine(config, checks=select(config)).scan(site))


def test_console_row_without_auth_wall_becomes_high(site):
    result = _scan(site, {
        "login_url": site + "/login", "username": "u", "password": "secret",
        "protected_paths": ["/account", "/admin-lite"],
    })
    assert result.auth.get("ok") is True, result.auth

    exposures = [f for f in result.findings if f.check_id == "LH-EXP-004"]
    assert exposures, "the catalogue row should fire on /grafana/login"
    assert exposures[0].severity.name == "HIGH"
    assert exposures[0].meta.get("severity_source") == "confirmed-anonymous"

    # a page that refuses the anonymous request must stay out of the auth findings
    aut = [f for f in result.findings if f.check_id == "LH-AUT-001"]
    assert aut, "admin-lite should still be reported as protected-only by design"
    assert all("/account" not in f.url for f in aut)


def test_console_row_stays_a_fingerprint_without_login(site):
    result = _scan(site, {})
    exposures = [f for f in result.findings if f.check_id == "LH-EXP-004"]
    assert exposures, "the row should still be found"
    assert exposures[0].severity.name != "HIGH"
    assert exposures[0].meta.get("severity_source") != "confirmed-anonymous"
