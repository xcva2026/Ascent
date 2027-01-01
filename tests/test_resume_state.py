"""Resume state must record on a plain run, or --resume has nothing to resume.

The flag only helped when the *first* run had also passed --resume, which is not the
flow anyone follows: you run a scan, it gets interrupted, you run it again with
--resume. Nothing had been written, so the second run redid all the work (194
requests where 20 were needed).
"""

from __future__ import annotations

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.models import Target
from lowhunt.scanstate import ScanState, key_for

TARGET = Target.parse("https://example.com")


def _engine(tmp_path, **kwargs) -> ScanEngine:
    config = ScanConfig(targets=[TARGET.url], rate=0, **kwargs)
    return ScanEngine(config)


def test_no_flags_means_no_state_file(tmp_path):
    assert _engine(tmp_path)._load_state(TARGET) is None


def test_a_state_dir_alone_records_without_skipping(tmp_path):
    # The CLI turns --state-dir into state_enabled; the engine keys off that flag
    # so a plain scan writes nothing.
    engine = _engine(tmp_path, state_dir=str(tmp_path), state_enabled=True)
    state = engine._load_state(TARGET)
    assert isinstance(state, ScanState)
    assert len(state) == 0                      # nothing to skip yet
    assert state.path == tmp_path / key_for(TARGET.host, TARGET.port)


def test_resume_loads_what_was_recorded(tmp_path):
    key = key_for(TARGET.host, TARGET.port)
    written = ScanState(tmp_path / key)
    written.mark("LH-SQL-001")
    written.save(force=True)
    engine = _engine(tmp_path, state_dir=str(tmp_path), resume=True)
    state = engine._load_state(TARGET)
    assert state.is_done("LH-SQL-001")
    assert not state.is_done("LH-XSS-001")