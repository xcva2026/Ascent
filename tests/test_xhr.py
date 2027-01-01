"""Rendered XHR: the endpoints a single-page app calls but never links."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.config import ScanConfig
from lowhunt.crawl import Spider
from lowhunt.models import Target
from lowhunt.render import MAX_REQUESTS, requests_from
from lowhunt.scope import Scope
from lowhunt.surface import Surface, harvest

SITE = "https://e.com"


def event(url: str, method: str = "Network.requestWillBeSent") -> dict:
    return {"method": method, "params": {"request": {"url": url}}}


def test_requests_are_taken_from_the_network_events() -> None:
    events = [event(SITE + "/api/items?q=1"), event(SITE + "/api/x", "Network.responseReceived")]
    assert requests_from(events) == [SITE + "/api/items?q=1"]


def test_duplicates_and_non_http_urls_are_dropped() -> None:
    events = [event(SITE + "/api/a"), event(SITE + "/api/a"), event("data:text/html,x"),
              event("ws://e.com/socket")]
    assert requests_from(events) == [SITE + "/api/a"]


def test_one_render_contributes_at_most_the_cap() -> None:
    events = [event(SITE + "/api/%d" % i) for i in range(MAX_REQUESTS * 2)]
    assert len(requests_from(events)) == MAX_REQUESTS


class FakeRenderer:
    def __init__(self, dom: str, calls=()) -> None:
        self._dom = dom
        self.calls = tuple(calls)
        self.asked: list[str] = []
        self.budget = 10

    @property
    def available(self) -> bool:
        return True

    async def dom(self, url: str):
        self.asked.append(url)
        return self._dom

    async def dom_with_requests(self, url: str):
        self.asked.append(url)
        return self._dom, self.calls


def build(renderer, pages: dict | None = None):
    pages = pages or {}

    def handler(url, kwargs):
        body = pages.get(url, "<html><body><div id=app></div></body></html>")
        return make_snapshot(url=url, body=body,
                             headers={"Content-Type": "text/html; charset=utf-8"})

    target = Target.parse(SITE)
    config = ScanConfig(targets=[SITE], rate=0, max_pages=8)
    spider = Spider(config, FakeTransport(handler), Scope.from_target(target),
                    seed_urls=[target.root], renderer=renderer)

    async def collect():
        return [obs async for obs in spider.crawl()]

    return run(collect())


def test_an_endpoint_the_rendered_page_called_is_crawled() -> None:
    renderer = FakeRenderer("<html><body>rendered</body></html>",
                            calls=[SITE + "/api/items?q=1"])
    observations = build(renderer)
    urls = [obs.url for obs in observations]
    assert SITE + "/api/items?q=1" in urls


def test_the_observation_carries_the_calls_and_the_inventory_records_them() -> None:
    renderer = FakeRenderer("<html><body>rendered</body></html>",
                            calls=[SITE + "/api/items?q=1"])
    observations = build(renderer)
    home = observations[0]
    assert SITE + "/api/items?q=1" in home.xhr
    surface = Surface()
    harvest(home, SITE, surface)
    assert "/api/items?q=1" in surface.endpoints      # keys are paths, not URLs
    assert "q" in surface.params


def test_an_out_of_scope_call_is_not_followed() -> None:
    renderer = FakeRenderer("<html><body>rendered</body></html>",
                            calls=["https://other.example/api/steal"])
    observations = build(renderer)
    urls = [obs.url for obs in observations]
    assert not any("other.example" in url for url in urls)


def test_a_renderer_without_the_new_method_still_works() -> None:
    class Old:
        available = True

        async def dom(self, url):
            return "<html><body>old renderer</body></html>"

    observations = build(Old())
    assert observations and observations[0].xhr == ()
