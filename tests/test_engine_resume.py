"""B3: --resume skips finished checks and only finished ones.

"Finished" is narrower than "attempted": a check that raised is retried next
time, because an exception is not an answer. These tests pin both halves.
"""

from __future__ import annotations

from conftest import FakeTransport, run

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck
from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.models import ScanResult, Severity, Target
from lowhunt.scanstate import ScanState, key_for
from lowhunt.scope import Scope


class _Recorder(TargetCheck):
    cost = 0

    def __init__(self, check_id: str) -> None:
        self.meta = CheckMeta(id=check_id, name=check_id, severity=Severity.INFO,
                              summary="s", remediation="r", cost=0)
        self.ran = False

    async def run(self, ctx, subject):
        self.ran = True
        return []


class _Boom(_Recorder):
    async def run(self, ctx, subject):
        self.ran = True
        raise RuntimeError("network said no")


def _engine(checks, state_dir: str, resume: bool = True) -> ScanEngine:
    config = ScanConfig(targets=["https://example.com"], rate=0,
                        resume=resume, state_dir=state_dir)
    return ScanEngine(config, checks=checks)


def _ctx(engine: ScanEngine, target: Target) -> CheckContext:
    return CheckContext(engine.config, FakeTransport(lambda url, kw: None), target,
                        Scope.from_target(target))


def test_done_check_is_skipped_and_counted(tmp_path):
    target = Target.parse("https://example.com")
    state = ScanState.load(tmp_path, key_for(target.host, target.port))
    state.mark("LH-ONE")
    state.save()

    first, second = _Recorder("LH-ONE"), _Recorder("LH-TWO")
    engine = _engine([first, second], str(tmp_path))
    engine._state = engine._load_state(target)
    result = ScanResult(target=target)

    run(engine._run_target_checks(_ctx(engine, target), target, result))
    assert first.ran is False
    assert second.ran is True
    assert result.stats.skipped_resume == 1


def test_completed_checks_are_persisted(tmp_path):
    target = Target.parse("https://example.com")
    engine = _engine([_Recorder("LH-THREE")], str(tmp_path))
    engine._state = engine._load_state(target)
    result = ScanResult(target=target)

    run(engine._run_target_checks(_ctx(engine, target), target, result))

    reloaded = ScanState.load(tmp_path, key_for(target.host, target.port))
    assert reloaded.is_done("LH-THREE")


def test_a_check_that_raised_is_not_marked_done(tmp_path):
    target = Target.parse("https://example.com")
    engine = _engine([_Boom("LH-BOOM")], str(tmp_path))
    engine._state = engine._load_state(target)
    result = ScanResult(target=target)

    run(engine._run_target_checks(_ctx(engine, target), target, result))

    reloaded = ScanState.load(tmp_path, key_for(target.host, target.port))
    assert reloaded.is_done("LH-BOOM") is False
    assert result.stats.check_errors == 1


def test_without_resume_no_state_is_used(tmp_path):
    target = Target.parse("https://example.com")
    engine = _engine([_Recorder("LH-X")], str(tmp_path), resume=False)
    assert engine._state is None

def test_skip_counters_survive_the_stats_rebuild(tmp_path):
    """_finish() swaps in the transport's stats object. The two "work we chose

    not to do" counters live on the old one, so they have to be carried across -
    otherwise the report says 0 skipped while the log says thousands."""
    import time

    from lowhunt.fingerprint import TechProfile
    from lowhunt.surface import Surface
    from lowhunt.transport import Transport

    target = Target.parse("https://example.com")
    engine = _engine([_Recorder("LH-ONE")], str(tmp_path), resume=False)
    result = ScanResult(target=target)
    result.stats.skipped_resume = 7
    result.stats.skipped_deadline = 3

    finished = engine._finish(result, Transport(engine.config), TechProfile(),
                              Surface(), time.perf_counter(), [])

    assert finished.stats.skipped_resume == 7
    assert finished.stats.skipped_deadline == 3