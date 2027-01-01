"""A10: the crawl must also start at the pages that need a session.

Logging in attaches the session to every check, but the spider still began at
the anonymous home page, so behind-the-login pages were never fetched and the
page checks never saw them. These tests pin the seed computation.
"""

from __future__ import annotations

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.models import Target
from lowhunt.registry import select


def _engine(auth_block: dict | None = None) -> ScanEngine:
    config = ScanConfig(targets=["https://example.com"], rate=0, auth=auth_block or {})
    return ScanEngine(config, checks=select(config))


def test_seeds_start_with_the_url_then_the_root():
    engine = _engine()
    target = Target.parse("https://example.com/app/login")
    seeds = engine._seed_urls(target)
    assert seeds[0] == target.url
    assert target.root in seeds
    assert len(seeds) == len(set(seeds))


def test_relative_extra_paths_are_made_absolute():
    target = Target.parse("https://example.com")
    seeds = _engine()._seed_urls(target, ["/account", "admin", "https://example.com/x"])
    assert seeds[-3:] == [
        "https://example.com/account",
        "https://example.com/admin",
        "https://example.com/x",
    ]
    assert len(seeds) == len(set(seeds))


def test_protected_paths_become_seeds_only_with_auth():
    without = _engine()
    assert without._auth_seeds(Target.parse("https://example.com")) == []

    block = {
        "login_url": "https://example.com/login",
        "username": "u",
        "password": "p",
        "protected_paths": ["/account", "/admin"],
    }
    with_auth = _engine(block)
    assert with_auth._auth_seeds(Target.parse("https://example.com")) == ["/account", "/admin"]

    target = Target.parse("https://example.com")
    seeds = with_auth._seed_urls(target, with_auth._auth_seeds(target))
    assert "https://example.com/account" in seeds
    assert "https://example.com/admin" in seeds


def test_empty_and_duplicate_paths_are_dropped():
    target = Target.parse("https://example.com")
    seeds = _engine()._seed_urls(target, ["", "  ", "/account", "/account", target.url])
    assert seeds.count("https://example.com/account") == 1
    assert target.url in seeds
    assert len(seeds) == len(set(seeds))
    assert all(item.strip() for item in seeds)
