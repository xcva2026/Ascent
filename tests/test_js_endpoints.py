"""What a bundle tells us: endpoints, not assets.

Single-page apps keep their backend calls in the bundle, and those are relative.
Mining only absolute URLs left every SPA's API invisible, and the mined list was
never fed back into the crawl at all.
"""

from __future__ import annotations

from lowhunt.crawl import mine_js_endpoints


def test_relative_api_path_is_mined():
    assert mine_js_endpoints(["fetch('/api/users')"]) == ["/api/users"]


def test_common_fetch_styles():
    blob = 'fetch("/api/a");xhr.open("GET","/api/b");var u="/rest/c";'
    assert set(mine_js_endpoints([blob])) == {"/api/a", "/api/b", "/rest/c"}


def test_static_assets_are_not_endpoints():
    blob = "load('/static/app.js'); img('/img/logo.png'); font('/f/x.woff2');"
    assert mine_js_endpoints([blob]) == []


def test_absolute_endpoint_survives_but_absolute_asset_does_not():
    assert mine_js_endpoints(["var s='https://api.example.com/v1/users';"]) == [
        "https://api.example.com/v1/users"
    ]
    assert mine_js_endpoints(["var s='https://cdn.example.com/lib.js';"]) == []


def test_duplicates_are_collapsed():
    assert mine_js_endpoints(["'/api/x'", "fetch('/api/x')"]) == ["/api/x"]
