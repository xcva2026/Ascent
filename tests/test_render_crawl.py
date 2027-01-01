"""The crawler must extract from the rendered DOM, not the shell."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.config import ScanConfig
from lowhunt.crawl import Spider
from lowhunt.models import Target
from lowhunt.scope import Scope

SHELL = b'<html><body><div id="root"></div><script src="/app.js"></script></body></html>'
RENDERED = '<html><body><a href="/from-js">rendered link</a></body></html>'


class _FakeRenderer:
    def __init__(self, html: str | None) -> None:
        self.html = html
        self.calls = 0

    async def dom(self, url: str) -> str | None:
        self.calls += 1
        return self.html


def _spider(renderer) -> tuple[Spider, Target]:
    target = Target.parse("http://example.test/")
    config = ScanConfig(targets=[target.url], max_pages=3, rate=0)
    transport = FakeTransport(lambda url, kw: make_snapshot(url=url, body=SHELL,
                                                          headers={"Content-Type": "text/html"}))
    return Spider(config, transport, Scope.from_target(target), seed_urls=[target.url],
                  renderer=renderer), target


def test_rendered_dom_supplies_the_links():
    renderer = _FakeRenderer(RENDERED)
    spider, target = _spider(renderer)
    obs = run(spider._fetch_one(target.url))
    assert renderer.calls == 1
    assert any(link.endswith("/from-js") for link in obs.links)


def test_without_a_renderer_nothing_changes():
    spider, target = _spider(None)
    obs = run(spider._fetch_one(target.url))
    assert not any(link.endswith("/from-js") for link in obs.links)
    # the shell's own script tag still reaches the frontier (via obs.scripts)
    assert any(script.endswith("/app.js") for script in obs.scripts)


def test_a_failed_render_falls_back_to_raw_html():
    renderer = _FakeRenderer(None)
    spider, target = _spider(renderer)
    obs = run(spider._fetch_one(target.url))
    assert renderer.calls == 1
    assert any(script.endswith("/app.js") for script in obs.scripts)
    assert not any(link.endswith("/from-js") for link in obs.links)
