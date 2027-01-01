"""E1: per-check cost, so the knobs can be turned with evidence.

The accumulator is trivial; what needs pinning is that the engine actually feeds
it and that the numbers reach the result, because a metric nobody collects is
worse than none - it looks like the scan was free.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck
from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.fingerprint import TechProfile
from lowhunt.metrics import CheckMetrics
from lowhunt.models import ScanResult, Severity, Target
from lowhunt.scope import Scope
from lowhunt.surface import Surface


def test_accumulator_sums_runs_requests_and_findings():
    metrics = CheckMetrics()
    metrics.record("LH-A", requests=3, seconds=0.5, findings=1)
    metrics.record("LH-A", requests=4, seconds=0.25, findings=0)
    row = metrics.as_dict()["LH-A"]
    assert row == {"runs": 2, "requests": 7, "seconds": 0.75, "findings": 1}


def test_rankings_are_stable_and_limited():
    metrics = CheckMetrics()
    metrics.record("LH-SLOW", requests=1, seconds=9.0, findings=0)
    metrics.record("LH-FAT", requests=66, seconds=0.1, findings=0)
    assert metrics.slowest(1)[0].check_id == "LH-SLOW"
    assert metrics.hungriest(1)[0].check_id == "LH-FAT"


class _Spender(TargetCheck):
    def __init__(self, check_id: str, calls: int) -> None:
        self.meta = CheckMeta(id=check_id, name=check_id, severity=Severity.INFO,
                              summary="s", remediation="r", cost=0)
        self.calls = calls

    async def run(self, ctx, subject):
        for _ in range(self.calls):
            await ctx.get("https://example.com/x", cache=False)
        return []


def test_engine_records_cost_per_check():
    def handler(url, kwargs):
        return make_snapshot(url=url, body="x")

    checks = [_Spender("LH-ONE", 2), _Spender("LH-TWO", 0)]
    config = ScanConfig(targets=["https://example.com"], rate=0)
    engine = ScanEngine(config, checks=checks)
    target = Target.parse("https://example.com")
    ctx = CheckContext(config, FakeTransport(handler), target, Scope.from_target(target))

    result = ScanResult(target=target)
    run(engine._run_target_checks(ctx, target, result))
    engine._finish(result, ctx.transport, TechProfile(), Surface(), 0.0, [])

    assert result.metrics["LH-ONE"]["runs"] == 1
    # exact, not ">=": a check is charged for its own sends only
    assert result.metrics["LH-ONE"]["requests"] == 2
    assert result.metrics["LH-TWO"]["requests"] == 0
