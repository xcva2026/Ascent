"""A proxy pool is a memory, not a judge."""

from __future__ import annotations

import time

from lowhunt.proxypool import ProxyPool, from_config, parse_proxies


def test_a_comma_list_becomes_clean_urls() -> None:
    assert parse_proxies("a:8080, http://b:3128, socks5://c:1080") == [
        "http://a:8080", "http://b:3128", "socks5://c:1080"]


def test_a_portless_entry_is_a_typo_not_a_proxy() -> None:
    assert parse_proxies("nope, http://d:0, ok:3128") == ["http://ok:3128"]


def test_comments_and_blanks_are_ignored() -> None:
    assert parse_proxies("# a comment\n\nhttp://a:1\n") == ["http://a:1"]


def test_an_empty_spec_means_no_pool() -> None:
    assert from_config("") is None


def test_pick_rotates_over_the_entries() -> None:
    pool = ProxyPool(urls=["http://a:1", "http://b:2"])
    assert [pool.pick(), pool.pick(), pool.pick()] == [
        "http://a:1", "http://b:2", "http://a:1"]


def test_a_failure_benches_that_proxy_only() -> None:
    pool = ProxyPool(urls=["http://a:1", "http://b:2"], cooldown=60)
    pool.report("http://a:1", False, "connect timeout")
    assert pool.healthy() == 1
    for _ in range(4):
        assert pool.pick() == "http://b:2"


def test_a_benched_proxy_comes_back_after_the_cooldown() -> None:
    pool = ProxyPool(urls=["http://a:1"], cooldown=0.05)
    pool.report("http://a:1", False, "boom")
    assert pool.pick() is None                  # nothing healthy right now
    time.sleep(0.08)
    assert pool.pick() == "http://a:1"          # down ten seconds is not gone


def test_a_success_clears_the_bench() -> None:
    pool = ProxyPool(urls=["http://a:1"], cooldown=60)
    pool.report("http://a:1", False, "boom")
    pool.report("http://a:1", True)
    assert pool.pick() == "http://a:1"


def test_when_everything_is_benched_pick_is_none() -> None:
    pool = ProxyPool(urls=["http://a:1", "http://b:2"], cooldown=60)
    pool.report("http://a:1", False)
    pool.report("http://b:2", False)
    assert pool.pick() is None
    assert pool.healthy() == 0


def test_the_report_says_why_it_was_benched() -> None:
    pool = ProxyPool(urls=["http://a:1"], cooldown=60)
    pool.report("http://a:1", False, "407 proxy auth required")
    row = pool.entries()[0].as_dict()
    assert row["failed"] == 1
    assert row["benched"] is True
    assert "407" in row["last_error"]
