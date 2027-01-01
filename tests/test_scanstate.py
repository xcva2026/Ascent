"""B3: the resume file must be boring, small and disposable.

The rules that matter: a corrupt or unknown-version file means "start fresh",
never "refuse to scan"; writes are atomic so a crash cannot leave half a JSON
document; and a clean state is not rewritten on every save.
"""

from __future__ import annotations

import json
import pathlib

from lowhunt.scanstate import VERSION, ScanState, key_for


def test_key_is_stable_and_path_safe():
    assert key_for("127.0.0.1", 8900) == "127.0.0.1-8900.json"
    assert key_for("a:b/c", 80) == "a_b_c-80.json"


def test_roundtrip_keeps_completed_ids(tmp_path):
    state = ScanState.load(tmp_path, "host-80.json")
    state.mark("LH-A")
    state.mark("LH-B")
    assert state.save() is True

    reloaded = ScanState.load(tmp_path, "host-80.json")
    assert reloaded.is_done("LH-A") and reloaded.is_done("LH-B")
    assert len(reloaded) == 2


def test_clean_state_is_not_rewritten(tmp_path):
    state = ScanState.load(tmp_path, "host-80.json")
    assert state.save() is False
    state.mark("LH-A")
    assert state.save() is True
    assert state.save() is False          # nothing new since the last write


def test_corrupt_file_starts_fresh(tmp_path):
    (tmp_path / "host-80.json").write_text("{not json", encoding="utf-8")
    state = ScanState.load(tmp_path, "host-80.json")
    assert len(state) == 0


def test_unknown_version_starts_fresh(tmp_path):
    (tmp_path / "host-80.json").write_text(
        json.dumps({"version": VERSION + 99, "completed": ["LH-A"]}), encoding="utf-8"
    )
    assert len(ScanState.load(tmp_path, "host-80.json")) == 0


def test_write_is_atomic_and_leaves_no_temp_files(tmp_path):
    state = ScanState.load(tmp_path, "host-80.json")
    state.mark("LH-A")
    state.save()
    assert (tmp_path / "host-80.json").exists()
    leftovers = [p.name for p in pathlib.Path(tmp_path).iterdir() if p.suffix == ".tmp"]
    assert leftovers == []
