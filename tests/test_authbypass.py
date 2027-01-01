"""Auth bypass: prove the gate and the router disagree, then report."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.authbypass import PATH_VARIANTS, AuthBypassCheck
from lowhunt.checks.base import CheckContext
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.scope import Scope

SITE = "https://portal.example.com"


def test_the_check_declares_its_identity() -> None:
    assert AuthBypassCheck.meta.id == "LH-ATB-001"
    assert AuthBypassCheck.meta.severity is Severity.HIGH


def test_the_variants_keep_the_base_path() -> None:
    for label, template in PATH_VARIANTS:
        rendered = template.format(path="https://p/admin", name="admin",
                                   upper="HTTPS://P/ADMIN")
        assert rendered.startswith(("https://p/admin", "HTTPS://P/ADMIN")), label


def scan(handler, paths=("/private",)):
    target = Target.parse(SITE)
    ctx = CheckContext(
        ScanConfig(targets=[SITE], rate=0,
                   auth={"protected_paths": list(paths), "success_marker": "in"}),
        FakeTransport(handler),  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )
    return run(AuthBypassCheck().run(ctx, target))


def gated_except_trailing_slash(url, kwargs):
    if url.rstrip("/").endswith("/private") and url.endswith("/private"):
        return make_snapshot(url=url, status=401, body="login required")
    if url.endswith("/private/"):
        return make_snapshot(url=url, body="<html><body>private area</body></html>",
                             headers={"Content-Type": "text/html"})
    return make_snapshot(url=url, status=404, body="nope")


def test_a_trailing_slash_that_bypasses_the_gate_is_high() -> None:
    findings = scan(gated_except_trailing_slash)
    assert findings
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED
    assert findings[0].meta.get("baseline_status") == 401


def test_a_properly_gated_path_is_silent() -> None:
    def handler(url, kwargs):
        return make_snapshot(url=url, status=401, body="login required")

    assert scan(handler) == []


def test_a_path_that_is_not_a_gate_is_not_tested() -> None:
    def handler(url, kwargs):
        return make_snapshot(url=url, body="<html><body>public</body></html>",
                             headers={"Content-Type": "text/html"})

    assert scan(handler) == []


def test_no_protected_paths_means_no_probe() -> None:
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0, auth={}),
                       FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(AuthBypassCheck().run(ctx, target)) == []


def test_a_routing_header_that_bypasses_the_gate_is_reported() -> None:
    def handler(url, kwargs):
        headers = kwargs.get("headers") or {}
        if "X-Original-URL" in headers:
            return make_snapshot(url=url, body="<html><body>private area</body></html>",
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, status=401, body="login required")

    findings = scan(handler)
    assert findings and findings[0].meta.get("variant") == "X-Original-URL"
