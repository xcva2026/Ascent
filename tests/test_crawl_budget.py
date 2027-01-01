"""The page budget is a cap, not a hint.

A wave used to be started in full regardless of how much room was left, so
"--max-pages 2" on a page with nine links fetched ten pages: ten times the
traffic and ten times the probes the operator asked for.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.config import ScanConfig
from lowhunt.crawl import Spider
from lowhunt.models import Target
from lowhunt.scope import Scope


def _collect(spider) -> list[object]:
    async def go():
        return [obs async for obs in spider.crawl()]

    return run(go())


def _spider(max_pages: int, links: int = 9) -> tuple[Spider, FakeTransport]:
    markup = "<html><body>" + "".join(
        f'<a href="/p{i}">p{i}</a>' for i in range(links)
    ) + "</body></html>"

    def handler(url, kwargs):
        return make_snapshot(url=url, body=markup,
                             headers={"Content-Type": "text/html; charset=utf-8"})

    transport = FakeTransport(handler)
    config = ScanConfig(
        targets=["https://example.com"], max_pages=max_pages, max_depth=3, rate=0
    )
    target = Target.parse("https://example.com")
    scope = Scope.from_target(target)
    return Spider(config, transport, scope, seed_urls=[target.root]), transport


def test_max_pages_bounds_a_single_wave():
    spider, _ = _spider(2)
    assert len(_collect(spider)) == 2
    assert spider.stats.fetched == 2


def test_max_pages_one_still_fetches_the_seed():
    spider, _ = _spider(1)
    assert len(_collect(spider)) == 1


def test_without_a_cap_the_wave_is_not_truncated():
    # 1 seed + 9 links + 9x9 => bounded by max_depth=3, not by a phantom slice
    spider, _ = _spider(50)
    got = _collect(spider)
    assert len(got) > 2
    assert spider.stats.fetched == len(got) <= 50
