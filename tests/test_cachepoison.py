"""Cache poisoning verdicts: reflection plus a cache layer, nothing else (A6)."""

from __future__ import annotations

from lowhunt import cachepoison

TOKEN = "lhcache123"


def test_a_reflected_token_in_a_cacheable_response_is_a_finding():
    ok, why = cachepoison.verdict("clean page", "hello " + TOKEN, TOKEN,
                                  {"Age": "12", "Cache-Control": "public, max-age=600"})
    assert ok is True
    assert "cacheable" in why


def test_reflection_without_a_cache_layer_is_not_reported():
    ok, why = cachepoison.verdict("clean", TOKEN, TOKEN, {"Cache-Control": "no-store"})
    assert ok is False
    assert "no cache layer" in why


def test_a_token_already_in_the_baseline_proves_nothing():
    ok, why = cachepoison.verdict("page " + TOKEN, "page " + TOKEN, TOKEN, {"Age": "1"})
    assert ok is False
    assert "baseline" in why


def test_no_reflection_no_finding():
    assert cachepoison.verdict("clean", "clean", TOKEN, {"Age": "1"})[0] is False


def test_cacheable_reads_proxy_markers_and_directives():
    assert cachepoison.cacheable({"X-Cache": "HIT"}) is True
    assert cachepoison.cacheable({"Cache-Control": "s-maxage=30"}) is True
    assert cachepoison.cacheable({}) is False


def test_the_probe_list_is_headers_a_cache_might_ignore():
    assert "X-Forwarded-Host" in cachepoison.PROBES
    assert "Host" not in cachepoison.PROBES
