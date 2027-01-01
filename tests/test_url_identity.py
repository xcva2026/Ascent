"""URL identity: the crawl frontier is a set, so its key decides what gets visited.

Two failure modes, and neither reports itself:

* the key is too coarse - two different pages collapse into one and the second is never
  fetched ("this site has no /admin");
* the key is too fine - the same page is fetched repeatedly under slightly different
  spellings ("this site is enormous").
"""

from __future__ import annotations

from lowhunt.utils import (absolutize, canonical_key, is_static, site_key,
                           strip_fragment, strip_tracking)


def test_the_default_port_is_not_part_of_the_identity() -> None:
    assert canonical_key("http://h/a") == canonical_key("http://h:80/a")
    assert canonical_key("https://h/a") == canonical_key("https://h:443/a")


def test_a_non_default_port_is_part_of_the_identity() -> None:
    assert canonical_key("http://h:8080/a") != canonical_key("http://h/a")
    assert "8080" in canonical_key("http://h:8080/a")


def test_the_scheme_is_not_part_of_the_identity() -> None:
    # http and https of the same path are the same page for crawling purposes.
    assert canonical_key("http://h/a") == canonical_key("https://h/a")


def test_the_host_is_case_insensitive_but_the_path_is_not() -> None:
    assert canonical_key("http://H/a") == canonical_key("http://h/a")
    assert canonical_key("http://h/A") != canonical_key("http://h/a")


def test_a_fragment_is_not_sent_to_the_server_so_it_is_not_identity() -> None:
    assert canonical_key("http://h/a#top") == canonical_key("http://h/a")


def test_query_order_does_not_matter_but_query_content_does() -> None:
    assert canonical_key("http://h/a?b=2&a=1") == canonical_key("http://h/a?a=1&b=2")
    assert canonical_key("http://h/a?a=1") != canonical_key("http://h/a?a=2")


def test_a_trailing_slash_is_the_same_page() -> None:
    assert canonical_key("http://h/a/") == canonical_key("http://h/a")


def test_repeated_slashes_are_collapsed() -> None:
    assert canonical_key("http://h//a///b") == canonical_key("http://h/a/b")


def test_an_empty_path_is_the_root() -> None:
    assert canonical_key("http://h") == canonical_key("http://h/")


def test_a_relative_reference_is_resolved_against_the_page() -> None:
    assert absolutize("http://h/dir/page", "sub") == "http://h/dir/sub"
    assert absolutize("http://h/dir/page", "/root") == "http://h/root"


def test_non_navigational_references_are_dropped() -> None:
    for ref in ("javascript:void(0)", "mailto:a@b", "tel:123", "#anchor", "data:,x"):
        assert absolutize("http://h/", ref) is None


def test_a_protocol_relative_reference_takes_the_page_scheme() -> None:
    assert absolutize("https://h/a", "//other/x") == "https://other/x"


def test_tracking_parameters_are_removed_before_deduplication() -> None:
    assert strip_tracking("http://h/a?utm_source=x&id=7") == "http://h/a?id=7"
    assert strip_tracking("http://h/a") == "http://h/a"


def test_a_fragment_is_stripped_but_the_query_survives() -> None:
    assert strip_fragment("http://h/a?b=1#frag") == "http://h/a?b=1"


def test_static_assets_are_recognised_by_extension() -> None:
    assert is_static("http://h/logo.PNG") is True
    assert is_static("http://h/style.CSS") is True
    assert is_static("http://h/page?x=1") is False
    assert is_static("http://h/no-extension") is False


def test_javascript_is_not_treated_as_a_static_page_asset() -> None:
    # Current behaviour: ".js" is not in the static set, so a link to a script is not
    # counted as a skipped page. Scripts are harvested by the script lane (engine
    # _harvest_scripts) rather than the page frontier, so this is consistent - but it
    # is not the same choice made for .css, which is why it gets its own test and a
    # comment instead of being folded into the test above.
    assert is_static("http://h/app.js") is False
    assert is_static("http://h/app.css") is True


def test_site_key_groups_subdomains_of_a_two_level_suffix() -> None:
    assert site_key("a.example.co.uk") == "example.co.uk"
    assert site_key("x.example.com") == "example.com"
    assert site_key("localhost") == "localhost"
