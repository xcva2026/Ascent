"""F2: certificate transparency parsing, and a failed lookup is not an answer."""

from __future__ import annotations

import json

from lowhunt import subdomain


def test_wildcards_and_foreign_names_are_filtered():
    payload = json.dumps([
        {"name_value": "a.example.com\nb.example.com"},
        {"name_value": "*.c.example.com"},
        {"name_value": "other.test"},
    ]).encode()
    assert subdomain.parse_crtsh(payload, "example.com") == [
        "a.example.com", "b.example.com", "c.example.com",
    ]


def test_garbage_payload_returns_nothing():
    assert subdomain.parse_crtsh(b"<html>busy</html>", "example.com") == []


def test_failed_lookup_is_empty_not_an_exception():
    def boom(url, timeout):
        raise OSError("no route")

    assert subdomain.enumerate("example.com", fetch=boom) == []


def test_results_are_capped():
    payload = json.dumps([{"name_value": f"h{i}.example.com"} for i in range(50)]).encode()
    assert len(subdomain.enumerate("example.com", limit=5, fetch=lambda url, t: payload)) == 5
