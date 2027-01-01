"""The environment report must never flatter the machine."""

from __future__ import annotations

import time

from lowhunt import doctor


def _probe(name: str, function, required: bool = False):
    return (name, function, required, "why it matters")


def test_a_working_probe_is_reported_available() -> None:
    rows = doctor.run((_probe("ok", lambda: "fine"),))
    assert rows[0].ok is True
    assert rows[0].detail == "fine"


def test_a_failing_optional_probe_is_unavailable_not_ok() -> None:
    def boom() -> str:
        raise RuntimeError("socksio not installed")

    rows = doctor.run((_probe("socks5", boom),))
    assert rows[0].ok is False
    assert "socksio not installed" in rows[0].detail
    assert doctor.summary(rows)["missing_required"] == []


def test_a_failing_required_probe_blocks() -> None:
    def boom() -> str:
        raise RuntimeError("kb missing")

    rows = doctor.run((_probe("knowledge", boom, required=True),))
    assert doctor.summary(rows)["missing_required"] == ["knowledge"]


def test_a_probe_that_hangs_is_a_timeout_not_a_hang() -> None:
    def slow() -> str:
        time.sleep(10)          # longer than the 6s box
        return "late"

    started = time.perf_counter()
    rows = doctor.run((_probe("slow", slow),))
    elapsed = time.perf_counter() - started
    assert 5 <= elapsed < 9      # the box gave up, the test did not wait out the sleep
    assert rows[0].ok is False
    assert "no answer" in rows[0].detail


def test_the_summary_counts_what_is_really_there() -> None:
    rows = doctor.run((_probe("a", lambda: "x"), _probe("b", lambda: "y")))
    summary = doctor.summary(rows)
    assert summary["available"] == 2
    assert summary["unavailable"] == 0
    assert summary["available_names"] == ["a", "b"]


def test_the_store_location_does_not_depend_on_the_working_directory(tmp_path,
                                                                   monkeypatch) -> None:
    from lowhunt import doctor, store

    monkeypatch.chdir(tmp_path)
    row = dict((probe.name, probe) for probe in doctor.run((("store", doctor._store,
                                                            False, "history"),)))[
        "store"]
    assert row.ok is True
    assert str(store.DEFAULT_PATH).startswith("\\\\") or ":" in str(store.DEFAULT_PATH)
    assert "lowhunt" in str(store.DEFAULT_PATH)
