"""Publishing a response is only useful if something replays it.

The engine runs the zero-cost page checks over the responses the probe lane
published, and nothing else: a rule that costs requests must not ride along on a
free pass.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckMeta, ObservationCheck
from lowhunt.checks.context import CheckContext
from lowhunt.checks.extras import NullOriginCorsCheck
from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine, _PageLane
from lowhunt.fingerprint import TechProfile
from lowhunt.models import ScanResult, Severity, Target
from lowhunt.scope import Scope
from lowhunt.surface import Surface


class PaidPageCheck(ObservationCheck):
    """A page rule that spends requests: the reuse pass must skip it."""

    meta = CheckMeta(
        id="LH-TST-900", name="paid page rule", severity=Severity.INFO,
        summary="test only", cost=4,
    )

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    async def run(self, ctx, subject):
        self.calls += 1
        return []


def _engine(checks):
    config = ScanConfig(targets=["http://lab.test/"], rate=0)
    engine = ScanEngine(config, checks=checks)
    target = Target.parse("http://lab.test/")
    ctx = CheckContext(config, FakeTransport(lambda url: make_snapshot(url=url)),
                       target, Scope.from_target(target))
    result = ScanResult(target=target)
    engine._lane = _PageLane(engine, ctx, target, result, TechProfile(), Surface())
    return engine, ctx, result


def _null_origin_snapshot():
    return make_snapshot(
        url="http://lab.test/api/data",
        headers={"Access-Control-Allow-Origin": "null",
                 "Access-Control-Allow-Credentials": "true"},
        body='{"rows":[1]}',
    )


def test_cost_zero_rule_runs_on_published_response():
    engine, ctx, result = _engine([NullOriginCorsCheck()])
    ctx.scratch_set("observations.reusable",
                    (("http://lab.test/api/data", _null_origin_snapshot()),))
    findings = run(engine._run_reused_observations(ctx, result))
    assert [f.check_id for f in findings] == ["LH-COR-003"]


def test_paid_rules_are_not_replayed():
    paid = PaidPageCheck()
    engine, ctx, result = _engine([paid])
    ctx.scratch_set("observations.reusable",
                    (("http://lab.test/api/data", _null_origin_snapshot()),))
    assert run(engine._run_reused_observations(ctx, result)) == []
    assert paid.calls == 0


def test_no_published_responses_is_a_no_op():
    engine, ctx, result = _engine([NullOriginCorsCheck()])
    assert run(engine._run_reused_observations(ctx, result)) == []
