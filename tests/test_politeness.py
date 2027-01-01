"""A scan against somebody else's site must not open at full speed.

The library default is 15 requests/second. Against a local fixture that is fine;
against a stranger it is how a scanner gets rate-limited, blocked, or reported.
The CLI therefore lowers the default for non-loopback targets unless the operator
chose a rate explicitly - and an explicit --rate always wins, because the operator
may know the target tolerates more.
"""

from __future__ import annotations

from lowhunt.cli import commands
from lowhunt.config import ScanConfig


def test_public_target_gets_the_polite_rate():
    config = ScanConfig(targets=["https://example.com"])
    polite = commands._polite_for_real_targets(config, explicit_rate=False)
    assert polite.rate == commands.POLITE_RATE


def test_loopback_keeps_the_library_default():
    config = ScanConfig(targets=["http://127.0.0.1:8080"])
    kept = commands._polite_for_real_targets(config, explicit_rate=False)
    assert kept.rate == config.rate


def test_localhost_name_counts_as_local():
    config = ScanConfig(targets=["http://localhost:8808"])
    kept = commands._polite_for_real_targets(config, explicit_rate=False)
    assert kept.rate == config.rate


def test_explicit_rate_wins_over_the_default_cap():
    config = ScanConfig(targets=["https://example.com"], rate=40.0)
    kept = commands._polite_for_real_targets(config, explicit_rate=True)
    assert kept.rate == 40.0


def test_a_mixed_target_list_is_treated_as_public():
    config = ScanConfig(targets=["https://example.com", "http://127.0.0.1:1"])
    polite = commands._polite_for_real_targets(config, explicit_rate=False)
    assert polite.rate == commands.POLITE_RATE