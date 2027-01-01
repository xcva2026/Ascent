"""LH-CAC-007: an unkeyed header inside a cacheable response (A6 wiring)."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.cache import CachePoisoningCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Severity
from lowhunt.checks.context import CheckContext
from lowhunt.checks.contract import CheckMeta


def test_the_check_is_registered_with_the_documented_id():
    assert CachePoisoningCheck.meta.id == "LH-CAC-007"
    assert isinstance(CachePoisoningCheck.meta, CheckMeta)
    assert CachePoisoningCheck.meta.severity is Severity.MEDIUM


def test_a_reflected_header_in_a_cacheable_response_is_reported():
    def handler(url, kw):
        header = (kw.get("headers") or {}).get("X-Forwarded-Host")
        if header:
            return make_snapshot(url=url, body="<p>" + header + "</p>",
                                 headers={"Age": "12", "Cache-Control": "public"})
        return make_snapshot(url=url, body="<p>clean</p>")

    transport = FakeTransport(handler)
    config = ScanConfig(targets=["http://example.com"])
    from lowhunt.models import Target
    from lowhunt.scope import Scope

    target = Target.parse("http://example.com")
    ctx = CheckContext(config, transport, target, Scope(target, config))
    findings = run(CachePoisoningCheck().run(ctx, target))
    assert findings and findings[0].meta["header"].startswith("X-Forwarded-Host")
