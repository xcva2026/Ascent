"""A4: the Rust extractor must agree with html.parser, or not run at all.

Parity is the whole contract. The fast path is allowed to bail out (and hand the
document back to Python); it is not allowed to return a different answer.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from lowhunt import fastcrawl
from lowhunt.crawl import _raw_from_parser, parse_page

CANDIDATES = (
    os.environ.get("LOWHUNT_FAST_LIB", ""),
    str(Path(__file__).resolve().parent.parent / "lowhunt_fast.dll"),
)


def library() -> str | None:
    for candidate in CANDIDATES:
        if candidate and Path(candidate).is_file():
            return candidate
    return fastcrawl.find_library()


LIB = library()
needs_library = pytest.mark.skipif(LIB is None, reason="Rust fast parser not built")


def normalise_python(raw: dict) -> dict:
    forms = []
    for spec in raw["forms"]:
        forms.append({
            "action": spec.get("action_raw", ""),
            "method": spec.get("method") or "get",
            "fields": [
                {"name": f.name, "type": f.type, "value": f.value, "accept": f.accept}
                for f in spec.get("fields") or ()
            ],
        })
    return {
        "links": list(raw["links"]),
        "scripts": list(raw["scripts"]),
        "forms": forms,
        "comments": list(raw["comments"]),
        "inline_js": list(raw["inline_js"]),
        "base_href": raw["base_href"],
    }


CORPUS = {
    "doctype": "<!doctype html><html><body><a href='/x'>x</a></body></html>",
    "base-late": "<a href='n'>n</a><base href='https://cdn.example.com/x/'>",
    "meta-refresh": "<meta http-equiv='refresh' content='0; url=/next'>",
    "form": ("<form action='/go' method='POST'><input name='a' value='1'>"
             "<input type='file' name='f' accept='.png'><textarea name='t'></textarea></form>"),
    "unquoted": "<a href=/plain>p</a><img src=/i.png>",
    "entities": "<a href='/x?a=1&amp;b=2&#51;'>e</a>",
    "bare-amp": "<a href='/login?user=admin&next=/home'>s</a>",
    "script": "<script>fetch('/api/v1/users'); const u='https://api.example.com/data';</script>",
    "comment": "<!-- TODO: remove --><a href='/c'>c</a>",
    "style": "<style>a{}</style><a href='/s'>s</a>",
    "uppercase": "<A HREF='/UP'>up</A><BASE HREF='/b/'>",
}


@needs_library
@pytest.mark.parametrize("name", sorted(CORPUS))
def test_fast_extraction_matches_html_parser(name, monkeypatch):
    monkeypatch.setenv("LOWHUNT_FAST_LIB", LIB or "")
    html = CORPUS[name]
    rust = fastcrawl.parse_raw(html)
    if rust is None:  # a bail-out is always allowed
        pytest.skip("document out of the fast path's scope")
    assert rust == normalise_python(_raw_from_parser(html))


@needs_library
def test_fast_path_returns_the_same_page(monkeypatch):
    """Through parse_page: same links/forms/comments, whatever engine ran."""
    html = CORPUS["form"] + CORPUS["script"] + CORPUS["base-late"]

    monkeypatch.setenv("LOWHUNT_FAST_LIB", LIB or "")
    monkeypatch.delenv("LOWHUNT_FAST", raising=False)
    plain = parse_page(html, "https://example.com/root/")

    monkeypatch.setenv("LOWHUNT_FAST", "1")
    assert fastcrawl.enabled()
    fast = parse_page(html, "https://example.com/root/")

    assert fast.links == plain.links
    assert fast.scripts == plain.scripts
    assert fast.comments == plain.comments
    assert fast.inline_js == plain.inline_js
    assert fast.base_href == plain.base_href
    assert [(f.action, f.method, [(x.name, x.type, x.value, x.accept) for x in f.fields])
            for f in fast.forms] == \
           [(f.action, f.method, [(x.name, x.type, x.value, x.accept) for x in f.fields])
            for f in plain.forms]


@needs_library
def test_out_of_scope_documents_bail_out(monkeypatch):
    monkeypatch.setenv("LOWHUNT_FAST_LIB", LIB or "")
    assert fastcrawl.parse_raw("<?xml version='1.0'?><a href='/x'>x</a>") is None
    assert fastcrawl.parse_raw("<![CDATA[hello]]>") is None
