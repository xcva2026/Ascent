"""The null-origin rule needs a response the page lane never produces.

LH-COR-003 reads Access-Control-Allow-Origin from an observation, but the crawler
never sends an Origin header, so on a real scan the rule could not fire however
broken the target was - it passed its unit test and stayed dead in the field.
The CORS probe now publishes the responses it fetched and the engine replays the
zero-cost page checks over them.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks import cors as cors_module
from lowhunt.checks.base import CheckContext
from lowhunt.checks.extras import NullOriginCorsCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Observation, Target
from lowhunt.scope import Scope

TARGET = Target.parse("http://lab.test/")


def _ctx(emit_cors: bool = True, scratch=("/api/data",)):
    def handler(url, kwargs):
        headers = {"Content-Type": "application/json"}
        if emit_cors:
            origin = (kwargs.get("headers") or {}).get("Origin", "")
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        return make_snapshot(url=url, body='{"rows":[1]}', headers=headers)

    ctx = CheckContext(ScanConfig(targets=[TARGET.url], rate=0),
                       FakeTransport(handler), TARGET, Scope.from_target(TARGET))
    if scratch:
        ctx.scratch_set("endpoints.api", tuple(scratch))
    return ctx


def test_null_origin_probe_is_published_for_reuse():
    ctx = _ctx()
    run(cors_module.CorsReflectionCheck().run(ctx, TARGET))
    published = ctx.scratch_get("observations.reusable", ())
    assert published, "the CORS probe must hand its responses to the page lane"
    assert any(snap.header("access-control-allow-origin").strip() == "null"
               for _, snap in published)


def test_rule_fires_on_the_published_response():
    ctx = _ctx()
    run(cors_module.CorsReflectionCheck().run(ctx, TARGET))
    published = dict(ctx.scratch_get("observations.reusable", ()))
    url, snap = next((u, s) for u, s in published.items()
                     if s.header("access-control-allow-origin").strip() == "null")
    findings = run(NullOriginCorsCheck().run(
        ctx, Observation(url=url, snapshot=snap)))
    assert [f.check_id for f in findings] == ["LH-COR-003"]
    assert "null" in findings[0].summary


def test_responses_without_cors_are_not_published():
    ctx = _ctx(emit_cors=False)
    run(cors_module.CorsReflectionCheck().run(ctx, TARGET))
    assert ctx.scratch_get("observations.reusable", ()) == ()


def test_publish_list_is_capped():
    # root + two API paths, four variants each: twelve responses, four kept
    ctx = _ctx(scratch=("/api/a", "/api/b"))
    run(cors_module.CorsReflectionCheck().run(ctx, TARGET))
    published = ctx.scratch_get("observations.reusable", ())
    assert 0 < len(published) <= cors_module._REUSE_CAP
