"""Certificate transparency: one GET, no key, and only in-domain names."""

from __future__ import annotations

import json

from lowhunt import ct


def test_a_wildcard_is_folded_to_the_domain_itself() -> None:
    assert ct.normalise("*.example.com", "example.com") == "example.com"


def test_a_name_from_another_domain_is_dropped() -> None:
    assert ct.normalise("notexample.com", "example.com") == ""
    assert ct.normalise("evil-example.com", "example.com") == ""


def test_the_apex_and_its_children_survive() -> None:
    assert ct.normalise("EXAMPLE.com.", "example.com") == "example.com"
    assert ct.normalise("deep.api.example.com", "example.com") == "deep.api.example.com"


def test_parse_deduplicates_and_sorts() -> None:
    rows = [{"name_value": "b.example.com\na.example.com"},
            {"common_name": "a.example.com"},
            {"name_value": "*.example.com"}]
    assert ct.parse(rows, "example.com") == ["a.example.com", "b.example.com",
                                             "example.com"]


def test_a_broken_answer_is_empty_not_an_exception() -> None:
    assert ct.parse("this is not json", "example.com") == []
    assert ct.parse([], "example.com") == []


def test_query_returns_empty_when_the_source_is_unreachable(monkeypatch) -> None:
    def boom(*args, **kwargs):
        raise OSError("no route")

    monkeypatch.setattr(ct, "urlopen", boom)
    assert ct.query("example.com") == []


def test_query_builds_the_expected_url(monkeypatch) -> None:
    seen: dict[str, str] = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return json.dumps([{"name_value": "www.example.com"}]).encode("utf-8")

    def fake_open(request, timeout=0):
        seen["url"] = request.full_url
        return FakeResponse()

    monkeypatch.setattr(ct, "urlopen", fake_open)
    assert ct.query("example.com") == ["www.example.com"]
    assert "%25.example.com" in seen["url"]
    assert "output=json" in seen["url"]
