"""A probe budget must not be spent on a page the check will not probe.

LH-CAC-003 allows four cache-deception probes per target. It used to claim one
before checking whether the page was the homepage or already static - so a five-page
site spent a slot on / and then starved whichever page the crawl reached last. On
the labelled lab that starved page was the one carrying the hole.
"""

from __future__ import annotations

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.cachedos import CacheDeceptionCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope

TARGET = Target.parse("http://lab.test/")
SLOTS = 4


def _ctx():
    def handler(url, kwargs):
        return make_snapshot(url=url, body="<html><body>page</body></html>",
                             headers={"content-type": "text/html; charset=utf-8"})

    return CheckContext(ScanConfig(targets=[TARGET.url], rate=0),
                        FakeTransport(handler), TARGET, Scope.from_target(TARGET))


def _remaining(ctx) -> int:
    spent = 0
    while spent < SLOTS and ctx.claim("cache-deception.probes", SLOTS):
        spent += 1
    return spent


def test_homepage_spends_no_probe_slot():
    ctx = _ctx()
    run(CacheDeceptionCheck().run(ctx, make_observation(url=TARGET.origin + "/")))
    assert _remaining(ctx) == SLOTS


def test_static_suffix_spends_no_probe_slot():
    ctx = _ctx()
    url = TARGET.origin + "/assets/app.css"
    run(CacheDeceptionCheck().run(ctx, make_observation(url=url)))
    assert _remaining(ctx) == SLOTS


def test_a_real_page_spends_one_probe_slot():
    ctx = _ctx()
    run(CacheDeceptionCheck().run(ctx, make_observation(url=TARGET.origin + "/orders/1")))
    assert _remaining(ctx) == SLOTS - 1