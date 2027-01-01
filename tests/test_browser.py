"""F1: rendering is opt-in, and its absence is an error, not a downgrade.

The unit under test is the seam, not Chrome: route extraction from a rendered
document, and the promise that a missing browser raises instead of pretending the
page was read.
"""

from __future__ import annotations

import pytest

from lowhunt.browser import BrowserUnavailable, chrome, spa


def test_missing_browser_raises(monkeypatch):
    monkeypatch.setattr(chrome, "find_chrome", lambda explicit=None: None)
    with pytest.raises(BrowserUnavailable):
        chrome.render("http://127.0.0.1:1/")


def test_explicit_missing_path_is_reported_as_missing(tmp_path):
    assert chrome.find_chrome(str(tmp_path / "nope")) is None


def test_routes_come_from_links_history_and_assignments():
    html = (
        "<a href='/a'>a</a>"
        "<script>history.pushState({}, '', '/b');"
        "location.replace('/c');location.href='/d';</script>"
        "<script>window.location = '/elsewhere';</script>"
    )
    found = spa.discover(html, "https://site.test/")
    assert found == [
        "https://site.test/a",
        "https://site.test/b",
        "https://site.test/c",
        "https://site.test/d",
    ]


def test_external_and_pseudo_links_are_dropped():
    html = "<a href='https://other.test/x'>o</a><a href='javascript:void(0)'>j</a>"
    assert spa.discover(html, "https://site.test/") == []


def test_malformed_markup_does_not_raise():
    assert spa.discover("<a href=/x><div", "https://site.test/") != []
