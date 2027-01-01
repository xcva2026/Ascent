"""Which catalogue rows are specific enough to keep.

This is the function behind the "twelve directory rows fired on one real site" fix.
It is also the last thing standing between a 8,183-row catalogue and a scan that turns
into a directory brute-force. Both directions matter: a row that names a product must
survive, and a row that only matches markup must not.

(The row that names no product but carries content evidence - the LFI pattern that
looks for a passwd file - is the case this gets wrong in the safest direction.)
"""

from __future__ import annotations

from lowhunt.exposure_types import GENERIC_TOKENS, Console, names_a_product


def _row(**kwargs) -> Console:
    base = dict(id="LH-NUC-X", product="", path="/", markers=(), severity="info",
                tag="fingerprint")
    base.update(kwargs)
    return Console(**base)


# -- must be kept ----------------------------------------------------------------


def test_markers_alone_prove_specificity() -> None:
    assert names_a_product(_row(markers=(b"Tomcat",))) is True


def test_a_header_matcher_proves_specificity() -> None:
    assert names_a_product(_row(headers=((b"Server", b"nginx"),))) is True


def test_a_pattern_with_a_product_token_is_kept() -> None:
    assert names_a_product(_row(patterns=(b"<title>ColdFusion Administrator</title>",))) is True


def test_a_short_but_specific_token_is_kept() -> None:
    # "<ng-app" leaves only the token "app"; the generic vocabulary, not a length
    # rule, is what keeps noise out.
    assert names_a_product(_row(patterns=(b"<ng-app",))) is True


# -- must be dropped -------------------------------------------------------------


def test_a_pattern_made_only_of_markup_is_dropped() -> None:
    assert names_a_product(_row(patterns=(b"<form action=",))) is False


def test_a_pattern_of_pure_generic_words_is_dropped() -> None:
    assert names_a_product(_row(patterns=(b'<meta http-equiv="Content-Type"',))) is False


def test_a_row_with_no_markers_and_no_patterns_is_dropped() -> None:
    assert names_a_product(_row()) is False


def test_every_generic_token_strips_to_nothing() -> None:
    for token in sorted(GENERIC_TOKENS):
        pattern = ("<" + token + ">").encode()
        assert names_a_product(_row(patterns=(pattern,))) is False, token


# -- the documented weak spot ----------------------------------------------------


def test_a_pattern_without_angle_brackets_is_kept_as_content_evidence() -> None:
    # "root:.*:0:0:" is a passwd file, not markup, so it is kept.
    assert names_a_product(_row(patterns=(b"root:.*:0:0:",))) is True


def test_a_pattern_that_mentions_a_tag_in_a_path_is_also_kept() -> None:
    # "/wp-content/" contains no "<", so the content-evidence branch keeps it even
    # though it names a directory rather than a product. That is the intended
    # direction: a kept row costs one request, a dropped row loses a check.
    assert names_a_product(_row(patterns=(b"/wp-content/",))) is True
