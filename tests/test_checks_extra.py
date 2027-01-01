"""Checks that were under-covered: soft-404 baselining, host header, TLS redirect,
plus the per-target work ledger that replaced racy instance counters.
"""

from __future__ import annotations

from typing import Any



from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.files import SensitiveFilesCheck, normalise_page
from lowhunt.checks.hostheader import HostHeaderInjectionCheck
from lowhunt.checks.redirects import OpenRedirectCheck
from lowhunt.checks.tls import HttpsRedirectCheck
from lowhunt.checks.xss import ReflectedInputCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Severity, Target
from lowhunt.scope import Scope


def make_ctx(handler=None, host: str = "example.com", scheme: str = "https") -> CheckContext:
    target = Target.parse(f"{scheme}://{host}")
    transport = FakeTransport(handler or (lambda url, kw: None))
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        transport,  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )


# --------------------------------------------------------------------------- #
# Per-target ledger
# --------------------------------------------------------------------------- #


def test_claim_enforces_limit():
    ctx = make_ctx()
    assert ctx.claim("k", 3) is True
    assert ctx.claim("k", 3) is True
    assert ctx.claim("k", 3) is True
    assert ctx.claim("k", 3) is False
    assert ctx.claims_used("k") == 3


def test_claim_keys_are_independent():
    ctx = make_ctx()
    assert ctx.claim("a", 1)
    assert ctx.claim("b", 1)
    assert not ctx.claim("a", 1)


def test_scratch_is_computed_once():
    ctx = make_ctx()
    calls: list[int] = []

    def factory() -> str:
        calls.append(1)
        return "value"

    assert ctx.scratch("key", factory) == "value"
    assert ctx.scratch("key", factory) == "value"
    assert len(calls) == 1


def test_open_redirect_respects_claimed_budget():
    """The cap lives on the context, so it survives high crawl concurrency."""
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=302,
                                                headers={"location": "/safe"}, body=""))
    check = OpenRedirectCheck()
    observations = [
        make_observation(url=f"https://example.com/go{i}?next=/home",
                         headers={"content-type": "text/html"})
        for i in range(check.MAX_URLS + 6)
    ]
    for obs in observations:
        run(check.run(ctx, obs))
    assert ctx.claims_used("open-redirect.urls") == check.MAX_URLS


# --------------------------------------------------------------------------- #
# Soft-404 baselining
# --------------------------------------------------------------------------- #


def test_normalise_collapses_volatile_tokens():
    a = normalise_page("<p>id=12345 ts=1700000000</p>")
    b = normalise_page("<p>id=99999 ts=1800000000</p>")
    assert a == b


def test_normalise_collapses_hex_blobs():
    a = normalise_page("token 9f8e7d6c5b4a3210 here")
    b = normalise_page("token abcdef0123456789 here")
    assert a == b


def test_catch_all_site_produces_no_file_findings():
    """Every path returning the same 200 page must not become 30 false positives."""

    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(
            url=url, status=200,
            headers={"content-type": "text/html"},
            body="<html><body><h1>Page not found</h1></body></html>",
        )

    ctx = make_ctx(handler)
    out = run(SensitiveFilesCheck().run(ctx, ctx.target))
    assert out == []


def test_real_file_behind_catch_all_site_is_still_found():
    def handler(url: str, kw: dict[str, Any]):
        if url.endswith("/.env"):
            return make_snapshot(url=url, status=200,
                                 headers={"content-type": "text/plain"},
                                 body=b"APP_KEY=base64:Zm9v\nDB_PASSWORD=hunter2\n")
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "text/html"},
                             body="<html><body><h1>Page not found</h1></body></html>")

    ctx = make_ctx(handler)
    out = run(SensitiveFilesCheck().run(ctx, ctx.target))
    assert len(out) == 1
    assert out[0].check_id == "LH-FIL-001"
    assert ".env" in out[0].url
    assert out[0].confidence.name == "CONFIRMED"


def test_baseline_is_computed_once_per_target():
    calls: list[str] = []

    def handler(url: str, kw: dict[str, Any]):
        calls.append(url)
        return make_snapshot(url=url, status=404,
                             headers={"content-type": "text/html"}, body=b"nope")

    ctx = make_ctx(handler)
    check = SensitiveFilesCheck()
    run(check.get_baseline(ctx))
    run(check.get_baseline(ctx))
    probe_requests = [c for c in calls if "nf" in c]
    assert len(probe_requests) == check.BASELINE_SAMPLES, "baseline must be memoised"


def test_dynamic_site_disables_baseline():
    counter = {"n": 0}

    def handler(url: str, kw: dict[str, Any]):
        counter["n"] += 1
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "text/html"},
                             body=f"<html><body><p>{'x' * counter['n'] * 50}</p></body></html>")

    ctx = make_ctx(handler)
    baseline = run(SensitiveFilesCheck().compute_baseline(ctx))
    assert baseline.active is False


def test_static_404_baseline_is_active():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=404,
                             headers={"content-type": "text/html"},
                             body=b"<html><body>not found</body></html>")

    ctx = make_ctx(handler)
    baseline = run(SensitiveFilesCheck().compute_baseline(ctx))
    assert baseline.active is True
    assert baseline.status == 404


# --------------------------------------------------------------------------- #
# Host header
# --------------------------------------------------------------------------- #


def test_host_header_reflected_in_location():
    def handler(url: str, kw: dict[str, Any]):
        forged = (kw.get("headers") or {}).get("Host", "")
        return make_snapshot(url=url, status=302,
                             headers={"location": f"https://{forged}/login"},
                             body=b"")

    ctx = make_ctx(handler)
    out = run(HostHeaderInjectionCheck().run(ctx, ctx.target))
    assert out
    assert out[0].severity is Severity.LOW
    assert out[0].confidence.name == "CONFIRMED"


def test_host_header_not_reflected_is_silent():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=302,
                             headers={"location": "/login"}, body=b"")

    ctx = make_ctx(handler)
    assert run(HostHeaderInjectionCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# Plaintext HTTP handling
# --------------------------------------------------------------------------- #


def test_http_without_https_redirect_is_flagged():
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=200,
                                                 headers={"content-type": "text/html"},
                                                 body=b"<html>plain</html>"),
                   scheme="https")
    out = run(HttpsRedirectCheck().run(ctx, ctx.target))
    assert out
    assert out[0].severity is Severity.MEDIUM


def test_http_redirected_to_https_is_silent():
    ctx = make_ctx(lambda url, kw: make_snapshot(url=url, status=301,
                                                 headers={"location": "https://example.com/"},
                                                 body=b""),
                   scheme="https")
    assert run(HttpsRedirectCheck().run(ctx, ctx.target)) == []


def test_http_refused_connection_is_silent():
    ctx = make_ctx(lambda url, kw: None, scheme="https")
    assert run(HttpsRedirectCheck().run(ctx, ctx.target)) == []


def test_plain_http_target_skips_tls_redirect_check():
    ctx = make_ctx(lambda url, kw: None, scheme="http")
    assert run(HttpsRedirectCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# Reflection budget
# --------------------------------------------------------------------------- #


def test_reflection_check_respects_claimed_budget():
    def handler(url: str, kw: dict[str, Any]):
        return make_snapshot(url=url, status=200,
                             headers={"content-type": "text/html"},
                             body=b"<html><body>static</body></html>")

    ctx = make_ctx(handler)
    check = ReflectedInputCheck()
    for i in range(check.MAX_URLS + 5):
        run(check.run(ctx, make_observation(
            url=f"https://example.com/s{i}?q=1",
            headers={"content-type": "text/html"},
        )))
    assert ctx.claims_used("reflection.urls") == check.MAX_URLS
