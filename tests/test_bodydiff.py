"""The differential decides whether an input did something, not how much."""

from __future__ import annotations

from lowhunt.bodydiff import MAX_LINES, compare, same, scrub, substantive
from lowhunt.inject import differs_from_baseline

PAGE = "\n".join([
    "<html><head><title>Items</title>",
    '<script>var nonce="9f8e7d6c5b4a3928";</script></head>',
    "<body><table><tr><td>row 0</td></tr></table>",
    "<p>showing 12 items</p>",
    '<input type="hidden" name="csrf" value="aaaaaaaaaaaaaaaa1234">',
    "</body></html>",
])


def test_identical_bodies_are_the_same() -> None:
    delta = compare(PAGE, PAGE)
    assert delta.same and not delta.substantive
    assert delta.changed == 0 and delta.similarity == 1.0


def test_a_fresh_nonce_alone_is_noise() -> None:
    other = PAGE.replace("9f8e7d6c5b4a3928", "1122334455667788")
    delta = compare(PAGE, other)
    assert delta.same and not delta.substantive
    assert delta.noise >= 1


def test_a_rotated_csrf_value_alone_is_noise() -> None:
    other = PAGE.replace("aaaaaaaaaaaaaaaa1234", "bbbbbbbbbbbbbbbb5678")
    assert same(PAGE, other)


def test_one_changed_word_is_substantive() -> None:
    other = PAGE.replace("showing 12 items", "showing 0 items")
    delta = compare(PAGE, other)
    assert not delta.same and delta.substantive
    assert delta.changed == 1
    assert any("showing 0 items" in sample for sample in delta.samples)


def test_an_added_line_is_substantive() -> None:
    other = PAGE.replace("</body>", "<div>debug output</div>\n</body>")
    assert substantive(PAGE, other)


def test_empty_against_content_is_substantive() -> None:
    assert substantive("", PAGE)
    assert substantive(PAGE, "")


def test_two_empty_bodies_are_the_same() -> None:
    assert same("", "")


def test_indentation_and_blank_lines_are_not_differences() -> None:
    other = PAGE.replace("<p>showing 12 items</p>", "    <p>showing 12 items</p>\n\n")
    assert same(PAGE, other)


def test_a_huge_body_is_capped() -> None:
    huge = "\n".join("line %d" % i for i in range(MAX_LINES * 2))
    delta = compare(huge, huge)
    assert delta.same


def test_scrub_replaces_regenerated_values() -> None:
    line = scrub("token=deadbeefdeadbeef9f8e7d6c5b4a3928 ts=2026-12-12T08:00:00Z")
    assert "deadbeefdeadbeef" not in line
    assert "2026-12-12T08:00:00Z" not in line


def test_the_old_behaviour_would_have_missed_this_pair() -> None:
    # The case that motivated the rewrite: two branches differing by one word,
    # where a character ratio stays above 0.99 and the divergence test never fires.
    false_branch = PAGE.replace("showing 12 items", "showing 0 items")
    assert compare(PAGE, false_branch).substantive
    assert differs_from_baseline(PAGE, PAGE) is False
    assert differs_from_baseline(PAGE, false_branch) is True
