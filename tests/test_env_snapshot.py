"""The environment snapshot is a record, not a gate."""

from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import selfcheck  # noqa: E402

from lowhunt import doctor  # noqa: E402


def test_a_snapshot_is_dated_and_lists_every_probe(tmp_path: pathlib.Path,
                                                   monkeypatch) -> None:
    rows = [doctor.Probe(name="python", ok=True, detail="3.10", matters="runtime"),
            doctor.Probe(name="docker", ok=False, detail="unavailable: missing",
                         matters="rebuild", required=False)]
    monkeypatch.setattr(doctor, "run", lambda: rows)
    target = tmp_path / "env.json"
    verdict = selfcheck.environment_snapshot(target)
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert verdict == "pass"                     # optional gaps do not fail the build
    assert payload["summary"]["available"] == 1
    assert payload["summary"]["unavailable_names"] == ["docker"]
    assert payload["captured_at"].endswith("+00:00")
    assert {probe["name"] for probe in payload["probes"]} == {"python", "docker"}


def test_a_missing_required_capability_fails_the_step(tmp_path: pathlib.Path,
                                                     monkeypatch) -> None:
    rows = [doctor.Probe(name="knowledge", ok=False, detail="unavailable: gone",
                         matters="rules need it", required=True)]
    monkeypatch.setattr(doctor, "run", lambda: rows)
    assert selfcheck.environment_snapshot(tmp_path / "env.json") == "fail"
