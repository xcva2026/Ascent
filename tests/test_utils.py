"""URL hygiene and text helpers."""

from __future__ import annotations

import pytest

from lowhunt.utils import (
    absolutize,
    canonical_key,
    dedupe_keep_order,
    drop_param,
    host_of,
    is_private_host,
    is_static,
    looks_like_secret,
    one_line,
    param_names,
    rand_token,
    sha1,
    site_key,
    strip_fragment,
    strip_tags,
    strip_tracking,
    truncate_middle,
    unescape_all,
    with_params,
)


# --------------------------------------------------------------------------- #
# absolutize
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("ref,expected", [
    ("/a/b", "https://example.com/a/b"),
    ("a", "https://example.com/dir/a"),
    ("../up", "https://example.com/up"),
    ("?q=1", "https://example.com/dir/page?q=1"),
    ("https://other.com/x", "https://other.com/x"),
    ("//cdn.com/x", "https://cdn.com/x"),
])
def test_absolutize_resolves(ref, expected):
    assert absolutize("https://example.com/dir/page", ref) == expected


@pytest.mark.parametrize("ref", [
    "javascript:void(0)",
    "mailto:a@b.c",
    "tel:+123",
    "data:text/html,x",
    "#anchor",
    "",
])
def test_absolutize_rejects_non_navigational(ref):
    assert absolutize("https://example.com/", ref) is None


# --------------------------------------------------------------------------- #
# canonical_key / dedupe
# --------------------------------------------------------------------------- #


def test_canonical_key_collapses_equivalent_urls():
    variants = [
        "https://example.com/a",
        "https://example.com/a/",
        "https://example.com/a#frag",
        "https://EXAMPLE.com/a",
        "https://example.com/a?",
    ]
    keys = {canonical_key(u) for u in variants}
    assert len(keys) == 1


def test_canonical_key_sorts_query_parameters():
    a = canonical_key("https://example.com/a?b=2&a=1")
    b = canonical_key("https://example.com/a?a=1&b=2")
    assert a == b


def test_canonical_key_keeps_query_distinct_from_no_query():
    assert canonical_key("https://example.com/a") != canonical_key("https://example.com/a?x=1")


def test_canonical_key_distinguishes_paths():
    assert canonical_key("https://example.com/a") != canonical_key("https://example.com/b")


def test_strip_tracking_removes_campaign_params():
    url = "https://example.com/p?id=7&utm_source=x&gclid=y&keep=1"
    cleaned = strip_tracking(url)
    assert "utm_source" not in cleaned
    assert "gclid" not in cleaned
    assert "id=7" in cleaned
    assert "keep=1" in cleaned


def test_strip_fragment():
    assert strip_fragment("https://e.com/a?b=1#c") == "https://e.com/a?b=1"


# --------------------------------------------------------------------------- #
# Query manipulation
# --------------------------------------------------------------------------- #


def test_with_params_merges_and_overwrites():
    url = with_params("https://e.com/a?x=1&y=2", {"y": "9", "z": "3"})
    assert "y=9" in url and "z=3" in url and "x=1" in url


def test_drop_param():
    url = drop_param("https://e.com/a?x=1&y=2", "x")
    assert "x=1" not in url and "y=2" in url


def test_param_names_preserves_order():
    assert param_names("https://e.com/?b=2&a=1") == ["b", "a"]


# --------------------------------------------------------------------------- #
# Host logic
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("host,site", [
    ("www.example.com", "example.com"),
    ("example.com", "example.com"),
    ("api.example.co.uk", "example.co.uk"),
    ("a.b.c.example.org", "example.org"),
    ("localhost", "localhost"),
])
def test_site_key(host, site):
    assert site_key(host) == site


def test_host_of_handles_garbage():
    assert host_of("https://Example.COM/x") == "example.com"
    assert host_of("not a url") == ""


def test_is_private_host():
    assert is_private_host("127.0.0.1")
    assert is_private_host("10.1.2.3")
    assert is_private_host("192.168.0.5")
    assert is_private_host("localhost")
    assert not is_private_host("8.8.8.8")


def test_is_static():
    assert is_static("https://e.com/a.png")
    assert is_static("https://e.com/x/y.css")
    assert not is_static("https://e.com/page")
    assert not is_static("https://e.com/api/users")


# --------------------------------------------------------------------------- #
# Text
# --------------------------------------------------------------------------- #


def test_strip_tags_collapses_markup():
    assert strip_tags("<p>hello <b>world</b></p>") == "hello world"


def test_unescape_all_handles_double_encoding():
    assert unescape_all("&amp;lt;script&amp;gt;") == "<script>"


def test_truncate_middle_and_one_line():
    assert len(truncate_middle("x" * 500, 100)) <= 100
    assert "\n" not in one_line("a\nb\nc")


def test_dedupe_keep_order():
    assert dedupe_keep_order(["a", "b", "a", "c"]) == ["a", "b", "c"]


def test_sha1_is_stable():
    assert sha1("abc") == sha1(b"abc")
    assert len(sha1("abc")) == 40


def test_rand_token_shape():
    token = rand_token("pre", 8)
    assert token.startswith("pre")
    assert len(token) == 11
    assert rand_token() != rand_token()


# --------------------------------------------------------------------------- #
# Secret heuristics
# --------------------------------------------------------------------------- #


def test_looks_like_secret_flags_high_entropy_literals():
    assert looks_like_secret("aB3xK9mQ2pL7vN4rT8wY1zC6")
    assert not looks_like_secret("short")
    assert not looks_like_secret("this-is-a-plain-hyphenated-phrase")


def test_looks_like_secret_ignores_paths():
    assert not looks_like_secret("/static/js/app.bundle.min.js")


def test_quiet_connection_resets_filters_only_socket_teardown_noise():
    import asyncio

    from lowhunt.utils import quiet_connection_resets

    loop = asyncio.new_event_loop()
    try:
        seen = []
        loop.set_exception_handler(lambda _loop, ctx: seen.append(ctx.get("exception")))
        quiet_connection_resets(loop)
        loop.call_exception_handler({"message": "closing", "exception": ConnectionResetError()})
        loop.call_exception_handler({"message": "closing", "exception": BrokenPipeError()})
        assert seen == []
        boom = RuntimeError("boom")
        loop.call_exception_handler({"message": "other", "exception": boom})
        assert seen == [boom]
    finally:
        loop.close()
