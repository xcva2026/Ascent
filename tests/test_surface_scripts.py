"""Reading endpoints out of a script - the only pointer a bundle gives."""

from __future__ import annotations

from types import SimpleNamespace

from lowhunt.surface import Surface, harvest, script_endpoints

ORIGIN = "https://shop.example.com"


def test_finds_a_fetch_call_and_its_parameter() -> None:
    text = 'fetch("/api/items?q=" + v)'
    rows = script_endpoints(text, ORIGIN + "/static/app.js", ORIGIN)
    assert ("https://shop.example.com/api/items?q=", "js-call") in rows


def test_a_commented_out_endpoint_is_not_an_endpoint() -> None:
    text = (
        '// fetch("/api/dead")'
        '\n/* fetch("/api/older") */'
        '\nfetch("/api/live")'
    )
    urls = [url for url, _ in script_endpoints(text, ORIGIN + "/a.js", ORIGIN)]
    assert all("/dead" not in url and "/older" not in url for url in urls)
    assert any("/api/live" in url for url in urls)


def test_a_script_on_another_host_is_not_followed() -> None:
    text = 'var base = "https://cdn.other.example/lib?v=1"; fetch("/api/ok")'
    urls = [url for url, _ in script_endpoints(text, ORIGIN + "/a.js", ORIGIN)]
    assert not any("other.example" in url for url in urls)
    assert any("/api/ok" in url for url in urls)


def test_harvest_records_scripts_and_inline_endpoints() -> None:
    observation = SimpleNamespace(
        url=ORIGIN + "/",
        scripts=("/static/app.js", "https://cdn.other.example/x.js"),
        inline_js=('fetch("/api/inline")',),
        forms=(),
    )
    surface = Surface()
    harvest(observation, ORIGIN, surface)
    # same-origin bundle is remembered for the fetcher; the CDN one is not
    assert surface.js_files == {"/static/app.js"}
    assert "/api/inline" in surface.endpoints


def test_harvest_reads_form_fields_as_parameters() -> None:
    field = SimpleNamespace(name="email")
    form = SimpleNamespace(action="/subscribe", fields=(field,))
    observation = SimpleNamespace(url=ORIGIN + "/", scripts=(), inline_js=(),
                                  forms=(form,))
    surface = Surface()
    harvest(observation, ORIGIN, surface)
    assert "email" in surface.params
    assert surface.forms == 1
