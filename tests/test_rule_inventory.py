"""The rule table has to be countable, or it grows unreviewed."""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import selfcheck  # noqa: E402

from lowhunt import preflight  # noqa: E402


def test_the_inventory_counts_the_table() -> None:
    table = preflight.describe()
    blockers = sum(1 for row in table if row["blocker"])
    assert len(table) >= 10
    assert blockers == 2          # knowledge and a socks5-only pool


def test_the_inventory_step_passes_when_the_table_exists(capsys) -> None:
    assert selfcheck.rule_inventory() == "pass"
    output = capsys.readouterr().out
    assert "rule(s)" in output and "blocker(s)" in output


def test_the_inventory_step_fails_when_the_table_is_empty(monkeypatch) -> None:
    monkeypatch.setattr(preflight, "describe", lambda: [])
    assert selfcheck.rule_inventory() == "fail"
