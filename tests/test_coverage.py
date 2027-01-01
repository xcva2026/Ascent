"""The coverage report must not be able to say less than it knows."""

from __future__ import annotations

import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools" / "lab"))

import coverage  # noqa: E402


def test_every_exemption_is_a_real_check() -> None:
    from lowhunt.registry import discover

    ids = {meta.id for meta in discover()}
    unknown = sorted(set(coverage.NOT_APPLICABLE) - ids)
    assert not unknown, "exempted ids that do not exist: " + ", ".join(unknown)


def test_every_exemption_carries_a_reason() -> None:
    for check_id, reason in coverage.NOT_APPLICABLE.items():
        assert reason and len(reason) > 10, check_id


def test_the_accounting_adds_up() -> None:
    result = coverage.report()
    assert (result["in_lab"] + result["not_applicable"] + result["dynamic"]
            + result["uncovered"]) == result["handwritten"]


def test_generated_ids_are_not_counted_as_uncovered() -> None:
    result = coverage.report(["LH-EXP-001", "LH-HDR-003"])
    assert result["handwritten"] == 2
    assert result["dynamic"] == 1
    assert "LH-EXP-001" not in result["uncovered_ids"]


def test_a_check_with_a_row_is_counted_as_covered() -> None:
    result = coverage.report(["LH-HDR-003"])
    assert result["in_lab"] == 1
    assert result["uncovered"] == 0
