"""The findings store keeps order, counts, and spills one JSON object per line."""

from __future__ import annotations

import json

from lowhunt import findingsstore


def test_it_counts_and_iterates_in_order():
    store = findingsstore.open_store()
    for index in range(3):
        store.add({"id": index})
    assert len(store) == 3
    assert [item["id"] for item in store] == [0, 1, 2]
    assert store.spilled == 0


def test_a_path_spills_one_json_object_per_line(tmp_path):
    path = tmp_path / "findings.jsonl"
    with findingsstore.open_store(path) as store:
        store.extend([{"id": 1}, {"id": 2}])
    lines = path.read_text(encoding="utf-8").strip().splitlines()
    assert [json.loads(line)["id"] for line in lines] == [1, 2]


def test_every_record_is_flushed_before_close(tmp_path):
    path = tmp_path / "partial.jsonl"
    store = findingsstore.open_store(path)
    store.add({"id": "kept"})
    on_disk = path.read_text(encoding="utf-8")
    store.close()
    assert "kept" in on_disk


def test_a_finding_like_object_is_serialised_through_as_dict(tmp_path):
    class Fake:
        def as_dict(self):
            return {"id": "via-as-dict"}

    path = tmp_path / "f.jsonl"
    with findingsstore.open_store(path) as store:
        store.add(Fake())
    assert json.loads(path.read_text(encoding="utf-8"))["id"] == "via-as-dict"
