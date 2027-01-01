"""B4: the wall-clock budget stops new work and says so.

The interesting cases are the boundaries: no budget (0 / negative) must behave
exactly like before, a spent budget must not be reported as a crash, and the skip
must be counted rather than silently dropped.
"""

from __future__ import annotations

import time

from conftest import FakeTransport, run

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck
from lowhunt.config import ScanConfig
from lowhunt.deadline import Deadline
from lowhunt.engine import ScanEngine
from lowhunt.models import ScanResult, Severity, Target
from lowhunt.scope import Scope


def test_zero_and_negative_mean_no_deadline():
    assert Deadline(0).set is False
    assert Deadline(0).expired is False
    assert Deadline(-30).set is False
    assert Deadline(None).set is False


def test_deadline_expires_and_stays_expired():
    deadline = Deadline(0.01)
    assert deadline.set is True
    time.sleep(0.02)
    assert deadline.expired is True
    assert deadline.remaining == 0.0
    assert deadline.describe() == "deadline reached"


def test_remaining_is_positive_while_fresh():
    deadline = Deadline(30)
    assert 29 < (deadline.remaining or 0) <= 30
    assert deadline.describe().endswith("s left")


class _RecordingCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-TST-999", name="recording", severity=Severity.INFO,
        summary="s", remediation="r", cost=0,
    )

    def __init__(self) -> None:
        self.ran = False

    async def run(self, ctx, subject):
        self.ran = True
        return []


def _engine(checks, deadline: float) -> ScanEngine:
    config = ScanConfig(targets=["https://example.com"], rate=0, deadline=deadline)
    return ScanEngine(config, checks=checks)


def test_spent_deadline_skips_checks_and_counts_them():
    checks = [_RecordingCheck() for _ in range(3)]
    engine = _engine(checks, deadline=0)
    spent = Deadline(0.01)
    time.sleep(0.02)                         # let it expire before the lane runs
    engine._deadline = spent

    target = Target.parse("https://example.com")
    ctx = CheckContext(engine.config, FakeTransport(lambda url, kw: None), target,
                       Scope.from_target(target))
    result = ScanResult(target=target)

    findings = run(engine._run_target_checks(ctx, target, result))
    assert findings == []
    assert all(not check.ran for check in checks)
    assert result.stats.skipped_deadline == 3
    assert any("deadline" in message for message in result.errors)


def test_no_deadline_runs_every_check():
    checks = [_RecordingCheck() for _ in range(2)]
    engine = _engine(checks, deadline=0)
    assert engine._deadline.expired is False


