"""CORS is an API problem: the rule must look past the home page.

Measured on the labelled lab: probing the root found nothing while /api/data
reflected every Origin. The crawl now publishes discovered API paths and the rule
probes them too.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks import cors as cors_module
from lowhunt.checks.base import CheckContext
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope

TARGET = Target.parse("http://lab.test/")


def _ctx(scratch=None):
    def handler(url, kwargs):
        origin = (kwargs.get("headers") or {}).get("Origin", "")
        echo = "/api/" in url          # only the API reflects
        headers = {"Content-Type": "application/json"}
        if echo:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        return make_snapshot(url=url, body='{"rows":[1]}', headers=headers)

    ctx = CheckContext(ScanConfig(targets=[TARGET.url], rate=0),
                       FakeTransport(handler), TARGET, Scope.from_target(TARGET))
    if scratch:
        ctx.scratch_set("endpoints.api", tuple(scratch))
    return ctx


def test_root_only_finds_nothing():
    check = cors_module.CorsReflectionCheck()
    assert run(check.run(_ctx(), TARGET)) == []


def test_discovered_api_path_is_probed():
    check = cors_module.CorsReflectionCheck()
    findings = run(check.run(_ctx(["/api/data"]), TARGET))
    assert findings, "the API path reflects Origin and must be reported"
    assert any("/api/data" in f.url for f in findings)


def test_scratch_is_bounded():
    # three paths are offered; the rule probes at most two of them
    check = cors_module.CorsReflectionCheck()
    findings = run(check.run(_ctx(["/api/a", "/api/b", "/api/c"]), TARGET))
    urls = {f.url for f in findings}
    assert not any("/api/c" in url for url in urls)
