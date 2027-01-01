"""LH-UPL-002: a write is proven only when the bytes come back (A7)."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.context import CheckContext
from lowhunt.checks.files import UploadLandsCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope


def context(handler) -> CheckContext:
    config = ScanConfig(targets=["http://example.com"])
    target = Target.parse("http://example.com")
    return CheckContext(config, FakeTransport(handler), target, Scope(target, config))


def test_the_check_is_aggressive_and_documented():
    assert UploadLandsCheck.meta.id == "LH-UPL-002"
    assert UploadLandsCheck.meta.aggressive is True


def test_no_upload_endpoint_means_no_finding():
    def handler(url, kw):
        return make_snapshot(url=url, status=404, body="nope")

    ctx = context(handler)
    assert run(UploadLandsCheck().run(ctx, ctx.target)) == []


def test_a_stored_file_that_comes_back_is_reported():
    state = {}

    def handler(url, kw):
        if url.endswith("/upload"):
            import re

            data = kw.get("data") or ""
            found = re.search("lowhunt-upload-[a-z0-9]+", data)
            state["marker"] = found.group(0) if found else ""
            return make_snapshot(url=url, status=201, body="stored")
        if "/files/" in url:
            return make_snapshot(url=url, status=200, body=state.get("marker", ""))
        return make_snapshot(url=url, status=204, body="")

    ctx = context(handler)
    findings = run(UploadLandsCheck().run(ctx, ctx.target))
    assert findings
    assert findings[0].meta["probe"].startswith("lowhunt-")
