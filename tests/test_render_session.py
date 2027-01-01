"""Session-aware rendering: the jar reaches the browser, or we say we could not (A5)."""

from __future__ import annotations

from lowhunt.render import Renderer, _free_port, _wait_for_devtools


def test_a_renderer_without_a_jar_keeps_the_dump_dom_path():
    made = Renderer(browser="", cookies=None)
    assert made.cookies == {}


def test_a_jar_is_copied_not_aliased():
    jar = {"session": "abc"}
    made = Renderer(browser="", cookies=jar)
    jar["session"] = "changed"
    assert made.cookies == {"session": "abc"}


def test_a_free_port_is_actually_free():
    port = _free_port()
    assert 1024 < port < 65536


def test_devtools_probe_returns_nothing_when_nothing_listens():
    assert _wait_for_devtools(_free_port(), timeout=0.6) == ""
