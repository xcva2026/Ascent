"""``lowhunt explain`` must stay a clean error for unknown check ids.

The fuzzy-suggestion branch used to iterate the metas dict (walking its string
keys) and crashed with ``AttributeError: 'str' object has no attribute 'id'``
before the friendly message could print.
"""

from __future__ import annotations

import argparse

from lowhunt.cli import commands


def _ns(check_id: str) -> argparse.Namespace:
    return argparse.Namespace(check_id=check_id)


def test_unknown_id_is_a_clean_error(capsys) -> None:
    assert commands.cmd_explain(_ns("LH-NUC-000001")) == 2
    err = capsys.readouterr().err
    assert "unknown check id: LH-NUC-000001" in err


def test_loose_needle_suggests_a_capped_list(capsys) -> None:
    # "NUC" matches thousands of imported checks; the suggestion list is capped.
    assert commands.cmd_explain(_ns("NUC")) == 2
    err = capsys.readouterr().err
    assert "did you mean:" in err
    assert err.count(",") <= 7


def test_known_id_still_prints_details(capsys) -> None:
    assert commands.cmd_explain(_ns("LH-COR-001")) == 0
    out = capsys.readouterr().out
    assert "LH-COR-001" in out
    assert "name" in out
