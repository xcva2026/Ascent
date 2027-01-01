"""A report is either complete or absent; never half written."""

from __future__ import annotations

import pathlib

import pytest

from lowhunt.models import ScanResult, Target
from lowhunt.report.base import ReportError, Reporter


class _Ok(Reporter):
    extension = "txt"

    def render(self, result: ScanResult) -> str:
        return "x" * 10_000


class _Boom(Reporter):
    extension = "txt"

    def render(self, result: ScanResult) -> str:
        raise RuntimeError("renderer died")


def _result() -> ScanResult:
    return ScanResult(target=Target.parse("http://example.test"), version="1.0.0b2")


def test_complete_report_is_written(tmp_path):
    path = _Ok().write(_result(), str(tmp_path), "ok")
    assert pathlib.Path(path).read_text(encoding="utf-8") == "x" * 10_000
    assert not list(tmp_path.glob("*.tmp"))


def test_failed_render_leaves_nothing_behind(tmp_path):
    with pytest.raises(RuntimeError):
        _Boom().write(_result(), str(tmp_path), "boom")
    assert not list(tmp_path.iterdir())


def test_unwritable_target_is_reported_not_swallowed(tmp_path):
    blocker = tmp_path / "out"
    blocker.write_text("i am a file, not a directory", encoding="utf-8")
    with pytest.raises(ReportError):
        _Ok().write(_result(), str(blocker), "x")
