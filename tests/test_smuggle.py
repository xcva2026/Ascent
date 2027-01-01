"""Smuggling is proven by two responses, not by two header names."""

from __future__ import annotations

from lowhunt.checks.smuggle import count_responses

CRLF = bytes([13, 10])


def test_one_response_is_not_smuggling() -> None:
    raw = b"HTTP/1.1 200 OK" + CRLF + b"Content-Length: 0" + CRLF * 2
    assert count_responses(raw) == 1


def test_two_responses_are() -> None:
    raw = (b"HTTP/1.1 200 OK" + CRLF * 2
           + b"HTTP/1.1 404 Not Found" + CRLF * 2)
    assert count_responses(raw) == 2


def test_an_empty_reply_counts_as_zero() -> None:
    assert count_responses(b"") == 0


def test_the_check_is_aggressive_only() -> None:
    from lowhunt.checks.smuggle import SmuggleCheck

    assert SmuggleCheck.meta.aggressive is True


def test_the_probe_carries_both_framings() -> None:
    from lowhunt import rawhttp

    payload = rawhttp.http_bytes("POST", "/x", "h:1", body=b"abc", framing="both")
    assert b"Content-Length: 3" in payload
    assert b"Transfer-Encoding: chunked" in payload
