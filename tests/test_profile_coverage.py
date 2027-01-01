"""Profile selection covers every check exactly once (no silent holes).

The full profile runs everything except the aggressive-gated rules, and turning
--aggressive on must close exactly that gap. Pinning the relationship instead of
a number keeps this honest when checks are added.
"""

from __future__ import annotations

from lowhunt.config import ScanConfig
from lowhunt.registry import discover, select


def config(**kw) -> ScanConfig:
    base = dict(targets=["http://example.com"], profile="full")
    base.update(kw)
    return ScanConfig(**base)


def test_full_plus_aggressive_selects_every_registered_check():
    metas = discover()
    aggressive_only = [meta for meta in metas if meta.aggressive]
    plain = select(config())
    with_aggressive = select(config(aggressive=True))
    assert len(plain) + len(aggressive_only) == len(metas)
    assert len(with_aggressive) == len(metas)


def test_every_aggressive_rule_is_absent_until_asked():
    plain_ids = {meta.id for meta in select(config())}
    for meta in discover():
        if meta.aggressive:
            assert meta.id not in plain_ids
