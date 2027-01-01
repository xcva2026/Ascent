"""End-to-end: the injectable fixture must produce exactly the HIGH findings.

Two assertions matter here:

* every planted high-severity bug is found (a check that only fires in a unit
  test with a fake transport has not been proven against real sockets);
* a site without those bugs produces none of them - the hostile fixture is
  deliberately badly behaved but not injectable, so any HIGH there is a false
  positive worth failing the build over.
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
def injectable_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), InjectionHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield "http://127.0.0.1:" + str(port)
    server.shutdown()
    server.server_close()


EXPECTED_HIGH = {
    "LH-SQL-001",
    "LH-LFI-001",
    "LH-SST-001",
    "LH-SRF-001",
    "LH-GIT-001",
    "LH-DMP-001",
    # inventory-era additions: a key in the bundle, an exposed console, an
    # exposed Actuator endpoint
    "LH-SEC-001",
    "LH-INF-011",
    "LH-SST-002",
    # The product page echoes the id into a <pre> on its error path, so the
    # reflection lands in text position with its own tag - an executable context,
    # not merely an unescaped one.
    "LH-XSS-002",
}


def test_injectable_fixture_yields_every_high_finding(injectable_site):
    config = ScanConfig(
        targets=[injectable_site],
        rate=0,
        concurrency=4,
        max_pages=8,
        max_depth=2,
        min_severity="high",
        formats=[],
        max_params_per_url=2,
    )
    result = run(ScanEngine(config, checks=select(config)).scan(injectable_site))
    assert result.stats.check_errors == 0, result.errors
    found = {f.check_id for f in result.findings if f.severity.name == "HIGH"}
    assert found == EXPECTED_HIGH, "missing: " + ", ".join(sorted(EXPECTED_HIGH - found))


def test_inventory_is_filled_from_the_crawl(injectable_site):
    config = ScanConfig(
        targets=[injectable_site], rate=0, concurrency=4, max_pages=8, max_depth=2,
        min_severity="info", formats=[],
    )
    result = run(ScanEngine(config, checks=select(config)).scan(injectable_site))
    assert result.tech, "fingerprint should name at least the server"
    assert "Python" in result.tech or any("Python" in name for name in result.tech)
    surface = result.surface
    assert surface["endpoint_count"] >= 5
    assert "file" in surface["params"] or "url" in surface["params"]
    assert result.grade in tuple("ABCDEF")
    assert 0 <= result.score <= 100
    assert "LH-INF-010" in {f.check_id for f in result.findings}, "server-status should be reported"


def test_high_findings_carry_evidence_and_confidence(injectable_site):
    config = ScanConfig(
        targets=[injectable_site], rate=0, concurrency=4, max_pages=6, max_depth=2,
        min_severity="high", formats=[],
    )
    result = run(ScanEngine(config, checks=select(config)).scan(injectable_site))
    assert result.findings
    for finding in result.findings:
        assert finding.evidence.matched or finding.evidence.response, finding.check_id
        assert finding.confidence.name in ("CONFIRMED", "FIRM")
        assert finding.remediation, "a HIGH finding without a fix is not shippable"


def test_badly_behaved_but_clean_site_has_no_high_findings():
    from hostile_site import Handler as HostileHandler

    server = ThreadingHTTPServer(("127.0.0.1", 0), HostileHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    url = "http://127.0.0.1:" + str(port)
    try:
        config = ScanConfig(
            targets=[url], rate=0, concurrency=4, max_pages=4, max_depth=1,
            min_severity="high", formats=[], timeout=6,
        )
        result = run(ScanEngine(config, checks=select(config)).scan(url))
    finally:
        server.shutdown()
        server.server_close()
    highs = [f.check_id for f in result.findings if f.severity.name == "HIGH"]
    assert not highs, "false positive on a non-injectable site: " + ", ".join(highs)
