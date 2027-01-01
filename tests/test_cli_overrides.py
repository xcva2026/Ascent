"""The CLI is a thin layer, so a dropped flag is invisible from the outside.

--profile was parsed, documented in --help and then never applied: a "quick"
scan still ran the full 2028-check catalogue, which is 2028 probes and about
140 seconds at the default rate. These tests pin the wiring.
"""

from __future__ import annotations

from lowhunt.cli.commands import _apply_overrides
from lowhunt.cli.parser import build_parser
from lowhunt.config import ScanConfig


def _config_for(*argv: str) -> ScanConfig:
    args = build_parser().parse_args(["scan", "-u", "https://example.com", *argv])
    return _apply_overrides(ScanConfig(targets=["https://example.com"]), args)


def test_profile_reaches_the_config():
    assert _config_for("--profile", "quick").profile == "quick"
    assert _config_for("--profile", "standard").profile == "standard"


def test_absent_profile_keeps_the_default():
    assert _config_for().profile == "full"


def test_budget_knobs_reach_the_config():
    config = _config_for("--max-pages", "2", "--max-depth", "1", "--rate", "3",
                         "--max-requests", "50")
    assert config.max_pages == 2
    assert config.max_depth == 1
    assert config.rate == 3.0
    assert config.max_requests == 50


def test_quick_profile_shrinks_the_selection():
    """The end the knob exists for: 155 checks, not 2028."""
    from lowhunt.registry import discover, select

    discover()
    quick = select(_config_for("--profile", "quick"))
    full = select(_config_for())
    assert len(quick) < len(full) / 4
    assert all(not c.id.startswith("LH-NUC-") for c in quick)
