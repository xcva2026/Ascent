"""Hostile fixture also exercises the API/disclosure checks end to end.

The hostile site is the "badly behaved but not exploitable" target: it must keep
producing zero high findings while four medium/info checks fire on the routes it
serves.
"""

from __future__ import annotations

import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.registry import select

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "examples"))

from hostile_site import Handler  # noqa: E402


def test_hostile_fixture_triggers_api_and_disclosure_checks():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = "http://127.0.0.1:" + str(server.server_address[1])
    try:
        # 24, not 8: the page budget is now honoured exactly, and the fixture's
        # home page advertises 19 links - the openapi route that LH-API-001 needs
        # is the 19th. A budget of 8 used to pass only because the crawler
        # overshot the cap by starting the whole wave anyway.
        config = ScanConfig(targets=[site], rate=0, max_pages=24, max_depth=2, formats=[])
        result = run(ScanEngine(config, checks=select(config)).scan(site))
    finally:
        server.shutdown()
        server.server_close()

    ids = {finding.check_id for finding in result.findings}
    assert result.stats.check_errors == 0
    highs = [f for f in result.findings if f.severity.name in ("HIGH", "CRITICAL")]
    assert not highs, "the hostile fixture must not produce high findings"
    assert {"LH-GQL-004", "LH-API-001", "LH-INF-016", "LH-DOC-002"} <= ids
