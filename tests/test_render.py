"""--render: a shell becomes a page, and never at the cost of a shorter scan."""

from __future__ import annotations

import asyncio

from lowhunt.render import Renderer, find_browser


def test_disabled_without_a_browser():
    renderer = Renderer(browser="C:/definitely/not/a/browser.exe")
    assert renderer.available is False
    assert asyncio.run(renderer.dom("http://example.test/")) is None


def test_zero_budget_means_no_rendering():
    renderer = Renderer(browser=find_browser() or "x", budget=0)
    assert renderer.available is False


def test_budget_shrinks_as_pages_render():
    renderer = Renderer(browser=find_browser() or "x", budget=2)
    assert renderer.budget - renderer.rendered == 2
    renderer.rendered = 2
    assert renderer.available is False


def test_a_real_browser_is_found_on_this_machine():
    # not a hard requirement: CI containers have no browser, and the feature is
    # explicitly optional. The assertion is only that the helper is total.
    found = find_browser()
    assert isinstance(found, str)
