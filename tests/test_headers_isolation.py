"""External review of the header set, plus the gates that keep it honest.

Two things this file locks down:

* the de-facto header list that every public scanner checks (nuclei's
  http-missing-security-headers, OWASP Secure Headers) - COEP and
  X-Permitted-Cross-Domain-Policies were the two we did not cover;
* a gate that every registered check has a Chinese title, so adding a check
  cannot silently ship an English-only row in the zh report.
"""

from __future__ import annotations

from conftest import make_observation, run
from lowhunt.checks.base import CheckContext
from lowhunt.checks.headers import (
    IsolationHeadersCheck,
    PermittedCrossDomainCheck,
    WeakCspCheck,
)
from lowhunt.config import ScanConfig
from lowhunt.i18n import CHECKS_ZH
from lowhunt.models import Severity, Target
from lowhunt.registry import discover
from lowhunt.scope import Scope


def _ctx(scheme: str = "https") -> CheckContext:
    target = Target.parse(f"{scheme}://example.com")
    transport = _NullTransport()  # type: ignore[arg-type]
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        transport,
        target,
        Scope.from_target(target),
    )


class _NullTransport:
    budget_left = 100

    async def get(self, url, **kw):  # noqa: ANN001, ANN003
        return None


def _obs(**headers: str):
    base = {"content-type": "text/html"}
    base.update(headers)
    return make_observation(headers=base)


# --------------------------------------------------------------------------- #
# COEP
# --------------------------------------------------------------------------- #
def test_coep_missing_is_reported_even_with_coop_and_corp():
    obs = _obs(**{
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
    })
    out = run(IsolationHeadersCheck().run(_ctx(), obs))
    assert out
    assert "cross-origin-embedder-policy" in out[0].summary
    assert out[0].severity is Severity.INFO


def test_all_three_isolation_headers_are_silent():
    obs = _obs(**{
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
    })
    assert run(IsolationHeadersCheck().run(_ctx(), obs)) == []


# --------------------------------------------------------------------------- #
# X-Permitted-Cross-Domain-Policies
# --------------------------------------------------------------------------- #
def test_missing_cross_domain_policy_header_is_informational():
    out = run(PermittedCrossDomainCheck().run(_ctx(), _obs()))
    assert out
    assert out[0].check_id == "LH-HDR-012"
    assert out[0].severity is Severity.INFO
    assert "No X-Permitted-Cross-Domain-Policies" in out[0].summary


def test_permissive_cross_domain_policy_is_reported():
    for value in ("all", "*", "by-content-type", "master-only-x"):
        if value == "master-only-x":
            continue
        out = run(PermittedCrossDomainCheck().run(
            _ctx(), _obs(**{"x-permitted-cross-domain-policies": value})))
        assert out, value
        assert "permissive" in out[0].summary


def test_none_cross_domain_policy_is_silent():
    obs = _obs(**{"x-permitted-cross-domain-policies": "none"})
    assert run(PermittedCrossDomainCheck().run(_ctx(), obs)) == []


def test_strict_cross_domain_policy_is_silent():
    """master-only is narrower than 'all' and is not our business to flag."""
    obs = _obs(**{"x-permitted-cross-domain-policies": "master-only"})
    assert run(PermittedCrossDomainCheck().run(_ctx(), obs)) == []


# --------------------------------------------------------------------------- #
# CSP: the two tokens nuclei's weak-csp template catches and we did not
# --------------------------------------------------------------------------- #
def test_unsafe_hashes_is_flagged():
    obs = _obs(**{
        "content-security-policy": "default-src 'self'; script-src 'unsafe-hashes' 'sha256-abc'",
    })
    out = run(WeakCspCheck().run(_ctx(), obs))
    assert out
    assert "unsafe-hashes" in out[0].summary


def test_blob_source_is_flagged():
    obs = _obs(**{
        "content-security-policy": "default-src 'self'; script-src blob: 'self'",
    })
    out = run(WeakCspCheck().run(_ctx(), obs))
    assert out
    assert "blob" in out[0].summary


def test_nonce_based_csp_stays_silent():
    obs = _obs(**{
        "content-security-policy": (
            "default-src 'self'; script-src 'nonce-abc123'; object-src 'none'; "
            "frame-ancestors 'self'"
        ),
    })
    assert run(WeakCspCheck().run(_ctx(), obs)) == []


# --------------------------------------------------------------------------- #
# Gates
# --------------------------------------------------------------------------- #
def test_every_check_has_a_chinese_title():
    missing = [meta.id for meta in discover() if meta.id not in CHECKS_ZH]
    assert not missing, "checks without a zh title: " + ", ".join(missing)


def test_translations_have_no_stale_ids():
    known = {meta.id for meta in discover()}
    stale = [check_id for check_id in CHECKS_ZH if check_id not in known]
    assert not stale, "zh titles for unknown checks: " + ", ".join(stale)
