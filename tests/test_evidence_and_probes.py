"""The promises the CLI makes that the renderers and probes used to ignore.

Three of them, in one place:

* --no-evidence must actually strip request/response excerpts from every format
  that can carry them, not just from one;
* a cookie without SameSite is only worth a finding when it looks like an
  authenticator (browsers default the attribute to Lax);
* --aggressive must verify an advertised write verb instead of trusting the
  Allow header - and must clean up after itself.
"""

from __future__ import annotations

from typing import Any

from conftest import FakeTransport, make_observation, make_snapshot, run
from lowhunt.checks.base import CheckContext
from lowhunt.checks.cookies import CookieSameSiteCheck
from lowhunt.checks.headers import WeakHstsCheck
from lowhunt.checks.methods import HttpMethodCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity, Target
from lowhunt.report import (
    HtmlReporter,
    JsonReporter,
    MarkdownReporter,
    write_all,
)
from lowhunt.scope import Scope

import json


# --------------------------------------------------------------------------- #
# --no-evidence
# --------------------------------------------------------------------------- #
def _result() -> ScanResult:
    target = Target.parse("https://example.com")
    finding = Finding(
        check_id="LH-FIL-001",
        title="Sensitive file exposed",
        severity=Severity.MEDIUM,
        url="https://example.com/.env",
        summary="dotenv is reachable",
        evidence=Evidence(
            request="GET /.env HTTP/1.1",
            response="APP_KEY=base64:Zm9v",
            note="captured exchange",
        ),
    )
    return ScanResult(
        target=target,
        findings=[finding],
        stats=ScanStats(requests=3, pages=1, elapsed_s=0.4),
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:01+00:00",
        version="1.0.0",
    )


def test_json_report_omits_evidence_when_disabled():
    payload = json.loads(JsonReporter(include_evidence=False).render(_result()))
    assert "evidence" not in payload["findings"][0]


def test_json_report_keeps_evidence_by_default():
    payload = json.loads(JsonReporter().render(_result()))
    assert payload["findings"][0]["evidence"]["request"].startswith("GET /.env")


def test_html_report_omits_evidence_when_disabled():
    text = HtmlReporter(include_evidence=False).render(_result())
    assert "APP_KEY" not in text
    assert "LH-FIL-001" in text          # the finding itself is still reported


def test_markdown_report_omits_evidence_when_disabled():
    text = MarkdownReporter(include_evidence=False).render(_result())
    assert "APP_KEY" not in text
    assert "LH-FIL-001" in text


def test_markdown_report_keeps_evidence_by_default():
    assert "Evidence" in MarkdownReporter().render(_result())


def test_write_all_forwards_the_flag(tmp_path):
    written = write_all(
        _result(), ["json", "html"], str(tmp_path), "scan", include_evidence=False
    )
    assert len(written) == 2
    for path in written:
        assert "APP_KEY" not in open(path, encoding="utf-8").read()


# --------------------------------------------------------------------------- #
# cookie noise
# --------------------------------------------------------------------------- #
def _ctx(handler: Any = None, *, aggressive: bool = False) -> CheckContext:
    target = Target.parse("https://example.com")
    transport = FakeTransport(handler or (lambda url, kw: None))
    config = ScanConfig(targets=[target.url], rate=0, aggressive=aggressive)
    return CheckContext(config, transport, target, Scope.from_target(target))  # type: ignore[arg-type]


def test_preference_cookie_without_samesite_is_informational():
    obs = make_observation(set_cookies=("theme=dark; Secure",))
    out = run(CookieSameSiteCheck().run(_ctx(), obs))
    assert out
    assert all(f.severity is Severity.INFO for f in out)
    assert all(f.confidence is Confidence.TENTATIVE for f in out)


def test_session_cookie_without_samesite_stays_low():
    obs = make_observation(set_cookies=("sessionid=abc123; Secure; HttpOnly",))
    out = run(CookieSameSiteCheck().run(_ctx(), obs))
    assert out
    assert out[0].severity is Severity.LOW
    assert out[0].confidence is Confidence.FIRM


# --------------------------------------------------------------------------- #
# --aggressive write verification
# --------------------------------------------------------------------------- #
def _allow_transport(write_status: int = 201) -> tuple[FakeTransport, list[tuple[str, str]]]:
    calls: list[tuple[str, str]] = []

    def handler(url: str, kw: dict[str, Any]):
        method = str(kw.get("method", "GET")).upper()
        calls.append((method, url))
        if method == "OPTIONS":
            return make_snapshot(
                url=url, status=200,
                headers={"allow": "GET, HEAD, PUT, DELETE"},
                body=b"",
            )
        if method == "PUT":
            return make_snapshot(url=url, status=write_status, body=b"")
        if method == "DELETE":
            return make_snapshot(url=url, status=204, body=b"")
        return make_snapshot(url=url, status=404, body=b"")

    return FakeTransport(handler), calls


def test_aggressive_probe_reports_an_accepted_write():
    transport, calls = _allow_transport()
    ctx = _ctx(aggressive=True)
    ctx.transport = transport
    out = run(HttpMethodCheck().run(ctx, ctx.target))
    slots = {f.meta.get("slot") for f in out}
    assert "methods-allow" in slots
    assert "methods-write" in slots
    write_finding = next(f for f in out if f.meta.get("slot") == "methods-write")
    assert write_finding.severity is Severity.MEDIUM
    assert write_finding.confidence is Confidence.CONFIRMED
    assert any(method == "PUT" for method, _ in calls)


def test_aggressive_probe_deletes_what_it_created():
    transport, calls = _allow_transport()
    ctx = _ctx(aggressive=True)
    ctx.transport = transport
    run(HttpMethodCheck().run(ctx, ctx.target))
    put_url = next(url for method, url in calls if method == "PUT")
    assert (("DELETE", put_url)) in calls


def test_without_aggressive_nothing_is_written():
    transport, calls = _allow_transport()
    ctx = _ctx(aggressive=False)
    ctx.transport = transport
    out = run(HttpMethodCheck().run(ctx, ctx.target))
    assert {f.meta.get("slot") for f in out} == {"methods-allow"}
    assert all(method not in {"PUT", "DELETE"} for method, _ in calls)


def test_refused_write_is_not_a_finding():
    """401/403/405 means the verb is gated or unimplemented: the safe outcome."""
    transport, _ = _allow_transport(write_status=405)
    ctx = _ctx(aggressive=True)
    ctx.transport = transport
    out = run(HttpMethodCheck().run(ctx, ctx.target))
    assert "methods-write" not in {f.meta.get("slot") for f in out}


# --------------------------------------------------------------------------- #
# HSTS bar
# --------------------------------------------------------------------------- #
def _hsts_obs(value: str):
    return make_observation(
        headers={"content-type": "text/html", "strict-transport-security": value}
    )


def test_hsts_one_year_is_accepted():
    obs = _hsts_obs("max-age=31536000; includeSubDomains")
    assert run(WeakHstsCheck().run(_ctx(), obs)) == []


def test_hsts_below_one_year_is_flagged():
    obs = _hsts_obs("max-age=15552000; includeSubDomains")
    out = run(WeakHstsCheck().run(_ctx(), obs))
    assert out
    assert "1 year" in out[0].summary
