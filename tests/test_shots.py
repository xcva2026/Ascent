"""A screenshot is evidence only if the browser made it and the bytes are hashed."""

from __future__ import annotations

import hashlib
import json
import pathlib

from lowhunt import evidence, shots


class _FakeRun:
    def __init__(self, payload: bytes | None, write: bool = True) -> None:
        self.payload = payload
        self.write = write

    def __call__(self, command, **kwargs):
        target = pathlib.Path([item for item in command
                               if str(item).startswith("--screenshot=")][0].split("=", 1)[1])
        if self.write and self.payload is not None:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.payload)
        return None


def test_a_shot_is_hashed_and_reported(tmp_path: pathlib.Path) -> None:
    payload = b"\x89PNG" + b"x" * 2000
    shot = shots.capture("http://h/", tmp_path / "a.png", browser="fake",
                         run=_FakeRun(payload))
    assert shot.ok is True
    assert shot.bytes == len(payload)
    assert shot.sha256 == hashlib.sha256(payload).hexdigest()


def test_a_blank_png_is_not_evidence(tmp_path: pathlib.Path) -> None:
    shot = shots.capture("http://h/", tmp_path / "a.png", browser="fake",
                         run=_FakeRun(b"\x89PNG"))
    assert shot.ok is False
    assert "blank page" in shot.reason


def test_a_browser_that_writes_nothing_is_reported(tmp_path: pathlib.Path) -> None:
    shot = shots.capture("http://h/", tmp_path / "a.png", browser="fake",
                         run=_FakeRun(None, write=False))
    assert shot.ok is False
    assert "without writing a file" in shot.reason


def test_no_browser_is_a_reason_not_an_exception(tmp_path: pathlib.Path,
                                                monkeypatch) -> None:
    # Empty string means "look it up"; patch the lookup so this test does not launch
    # a real browser (it cost 10s per run when it did).
    monkeypatch.setattr(shots, "find_browser", lambda explicit="": "")
    shot = shots.capture("http://h/", tmp_path / "a.png", browser="")
    assert shot.ok is False
    assert "no Chromium-family browser found" in shot.reason


def test_a_shot_can_be_added_to_a_package_and_verified(tmp_path: pathlib.Path) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"target": {"host": "h"}, "findings": []}),
                      encoding="utf-8")
    pack = tmp_path / "pack"
    manifest = evidence.pack(report, pack)
    shot_path = tmp_path / "shot.png"
    shot_path.write_bytes(b"\x89PNG" + b"y" * 2000)
    manifest = evidence.add_shot(manifest, pack, shot_path, url="http://h/")
    (pack / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert manifest["shots"][0]["url"] == "http://h/"
    result = evidence.verify(pack)
    assert result["ok"] is True


def test_a_destination_without_an_extension_gets_png(tmp_path):
    payload = b"\x89PNG" + b"x" * 2000
    shot = shots.capture("http://h/", tmp_path / "capture", browser="fake",
                         run=_FakeRun(payload))
    assert shot.ok is True
    assert shot.path.endswith("capture.png")


def test_a_directory_destination_gets_a_url_named_file(tmp_path):
    payload = b"\x89PNG" + b"x" * 2000
    folder = tmp_path / "shots"
    folder.mkdir()
    shot = shots.capture("http://example.test/page", folder, browser="fake",
                         run=_FakeRun(payload))
    assert shot.ok is True
    assert pathlib.Path(shot.path).parent == folder.resolve()
    assert pathlib.Path(shot.path).name.startswith("shot-")
    assert shot.path.endswith(".png")


def test_a_destination_without_an_extension_gets_png(tmp_path):
    payload = b"\x89PNG" + b"x" * 2000
    shot = shots.capture("http://h/", tmp_path / "capture", browser="fake",
                         run=_FakeRun(payload))
    assert shot.ok is True
    assert shot.path.endswith("capture.png")


def test_a_directory_destination_gets_a_url_named_file(tmp_path):
    payload = b"\x89PNG" + b"x" * 2000
    folder = tmp_path / "shots"
    folder.mkdir()
    shot = shots.capture("http://example.test/page", folder, browser="fake",
                         run=_FakeRun(payload))
    assert shot.ok is True
    assert pathlib.Path(shot.path).parent == folder.resolve()
    assert pathlib.Path(shot.path).name.startswith("shot-")
    assert shot.path.endswith(".png")
