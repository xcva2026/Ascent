"""CAC-002: a response a shared cache may not store needs no Vary: Origin.

The rule used to skip only when the Cache-Control value contained the literal
string "cache-control", which no value ever does. A correctly marked private
response was therefore reported as cacheable - a false positive on exactly the
deployments that did the right thing.

Both remedies in the rule's own remediation text are alternatives: send
Vary: Origin, or make the response unstoreable.
"""

from __future__ import annotations

from conftest import make_observation, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.cache import VaryOriginCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope

TARGET = Target.parse("http://lab.test/")


def _ctx():
    return CheckContext(ScanConfig(targets=[TARGET.url], rate=0), None, TARGET,
                        Scope.from_target(TARGET))


def _observe(cache_control, vary=None):
    headers = {"access-control-allow-origin": "https://app.example.test"}
    if cache_control is not None:
        headers["cache-control"] = cache_control
    if vary is not None:
        headers["vary"] = vary
    return make_observation(url=TARGET.origin + "/api/rates", headers=headers,
                            body='{"rate": 1.2}')


def test_private_response_is_not_reported():
    findings = run(VaryOriginCheck().run(_ctx(), _observe("private, max-age=0")))
    assert findings == []


def test_no_store_response_is_not_reported():
    findings = run(VaryOriginCheck().run(_ctx(), _observe("no-store")))
    assert findings == []


def test_vary_origin_is_not_reported():
    findings = run(VaryOriginCheck().run(_ctx(), _observe("public, max-age=60", "Origin")))
    assert findings == []


def test_cacheable_response_without_vary_is_reported():
    findings = run(VaryOriginCheck().run(_ctx(), _observe("public, max-age=60")))
    assert [f.check_id for f in findings] == ["LH-CAC-002"]