"""URLs found outside the link graph still get fetched - within the budget."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.config import ScanConfig
from lowhunt.crawl import Spider
from lowhunt.models import Target
from lowhunt.scope import Scope


def _spider(max_pages: int = 5) -> tuple[Spider, list[str]]:
    seen: list[str] = []

    def handler(url, kwargs):
        seen.append(url)
        return make_snapshot(url=url, body="<html><body>plain</body></html>",
                             headers={"Content-Type": "text/html; charset=utf-8"})

    config = ScanConfig(targets=["https://example.com"], max_pages=max_pages,
                        max_depth=3, rate=0)
    target = Target.parse("https://example.com")
    spider = Spider(config, FakeTransport(handler), Scope.from_target(target),
                    seed_urls=[target.root])
    return spider, seen


def _collect(spider) -> list[object]:
    async def go():
        return [obs async for obs in spider.crawl()]

    return run(go())


def test_an_enqueued_url_is_fetched_in_the_same_crawl() -> None:
    spider, seen = _spider()
    spider.enqueue("https://example.com/api/items?q=1")
    _collect(spider)
    assert "https://example.com/api/items?q=1" in seen


def test_an_enqueued_url_still_obeys_the_page_budget() -> None:
    spider, seen = _spider(max_pages=1)
    spider.enqueue("https://example.com/api/one")
    spider.enqueue("https://example.com/api/two")
    _collect(spider)
    assert not any("/api/" in url for url in seen)   # the budget was already spent


def test_an_enqueued_url_outside_scope_is_skipped() -> None:
    spider, seen = _spider()
    spider.enqueue("https://other.example/api/steal")
    _collect(spider)
    assert not any("other.example" in url for url in seen)


def test_enqueueing_nothing_is_not_an_error() -> None:
    spider, seen = _spider()
    spider.enqueue("")
    _collect(spider)
    pages = [url for url in seen if not url.endswith("/robots.txt")]
    assert pages == ["https://example.com/"]
