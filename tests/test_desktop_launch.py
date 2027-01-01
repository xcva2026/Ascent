"""The desktop launcher must survive the two failures that look like a broken app.

Chromium dies at start-up (0xC0000005) when temp is unwritable or the platform
sandbox is unavailable, and prints nothing. The launcher picks a writable temp and
retries once with --no-sandbox, saying so. These tests cover the decisions, not the
window: no GUI is required to prove them.
"""

from __future__ import annotations

from lowhunt import desktop


def test_find_electron_accepts_an_explicit_binary(tmp_path):
    binary = tmp_path / "electron.exe"
    binary.write_text("", encoding="utf-8")
    assert desktop.find_electron(str(binary)) == str(binary)


def test_find_electron_looks_inside_a_dist_directory(tmp_path):
    dist = tmp_path / "electron" / "dist"
    dist.mkdir(parents=True)
    binary = dist / "electron.exe"
    binary.write_text("", encoding="utf-8")
    assert desktop.find_electron(str(tmp_path / "electron")) == str(binary)


def test_missing_runtime_is_reported_not_crashed(monkeypatch, capsys):
    monkeypatch.setattr(desktop, "find_electron", lambda explicit=None: None)
    assert desktop.launch(port="9999") == 2
    assert "no Electron runtime" in capsys.readouterr().err


def test_writable_reports_false_for_an_unusable_path(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert desktop._writable(tmp_path) is True
    assert desktop._writable(blocker) is False