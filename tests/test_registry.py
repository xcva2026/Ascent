"""Check discovery and selection semantics."""

from __future__ import annotations

import pytest

from lowhunt.checks.base import CheckMeta, register
from lowhunt.config import ScanConfig
from lowhunt.models import Severity
from lowhunt.registry import describe_checks, discover, select


def test_discovery_finds_checks():
    metas = discover()
    assert len(metas) >= 30
    ids = {m.id for m in metas}
    assert "LH-HDR-001" in ids
    assert "LH-COR-001" in ids


def test_check_ids_are_unique():
    metas = discover()
    assert len(metas) == len({m.id for m in metas})


def test_every_meta_has_required_fields():
    for meta in discover():
        assert meta.name
        assert meta.summary
        assert isinstance(meta.severity, Severity)
        assert meta.tags, f"{meta.id} has no tags"


def test_describe_checks_is_readable():
    text = describe_checks()
    assert "LH-HDR-001" in text
    assert "checks registered" in text


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #


def test_select_returns_instances():
    checks = select(ScanConfig(targets=["https://e.com"]))
    assert checks
    assert all(hasattr(c, "run") for c in checks)


def test_select_respects_min_severity():
    config = ScanConfig(targets=["https://e.com"], min_severity="medium")
    checks = select(config)
    assert all(c.severity.value >= Severity.MEDIUM.value for c in checks)


def test_select_respects_disable_list():
    config = ScanConfig(targets=["https://e.com"], disable=["LH-HDR-001"])
    ids = {c.id for c in select(config)}
    assert "LH-HDR-001" not in ids


def test_select_can_disable_by_tag():
    config = ScanConfig(targets=["https://e.com"], disable=["cookies"])
    ids = {c.id for c in select(config)}
    assert not any(i.startswith("LH-CKI") for i in ids)


def test_select_honours_explicit_check_list():
    config = ScanConfig(targets=["https://e.com"], min_severity="info")
    checks = select(config, check_ids=["LH-HDR-001", "LH-COR-001"])
    assert {c.id for c in checks} == {"LH-HDR-001", "LH-COR-001"}


def test_select_raises_on_unknown_id():
    with pytest.raises(KeyError):
        select(ScanConfig(targets=["https://e.com"]), check_ids=["NOPE-999"])


def test_select_filters_by_tag():
    config = ScanConfig(targets=["https://e.com"], tags=["cors"], min_severity="info")
    checks = select(config)
    assert checks
    assert all("cors" in c.meta.tags for c in checks)


def test_aggressive_checks_are_opt_in():
    plain = {c.id for c in select(ScanConfig(targets=["https://e.com"], min_severity="info"))}
    aggressive = {
        c.id for c in select(
            ScanConfig(targets=["https://e.com"], min_severity="info", aggressive=True)
        )
    }
    assert plain <= aggressive


# --------------------------------------------------------------------------- #
# Registration guard rails
# --------------------------------------------------------------------------- #


def test_duplicate_id_is_rejected():
    from lowhunt.checks.base import BaseCheck

    class Dummy(BaseCheck):
        meta = CheckMeta(
            id="LH-HDR-001",          # deliberately collides
            name="dupe",
            severity=Severity.INFO,
            summary="x",
        )

        async def run(self, ctx, subject):
            return []

    with pytest.raises(ValueError):
        register(Dummy)


def test_meta_requires_a_severity():
    with pytest.raises(TypeError):
        CheckMeta(id="LH-X-1", name="x", severity="low", summary="s")  # type: ignore[arg-type]
