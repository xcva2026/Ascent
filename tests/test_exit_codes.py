"""Exit codes: a scan that never reached the target must not look successful."""

from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "run.py", *args], cwd=str(ROOT),
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=180)


def test_unreachable_target_exits_nonzero(tmp_path):
    result = _run("scan", "-u", "http://127.0.0.1:1", "--profile", "quick",
                  "--max-pages", "1", "-o", str(tmp_path), "-q")
    assert result.returncode == 2, result.stderr[-400:]
    assert "nothing could be fetched" in result.stderr
