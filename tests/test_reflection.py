"""Where the payload lands decides what it can do; the classifier has to know."""

from __future__ import annotations

from lowhunt.reflection import Reflection, classify, verdict

Q = chr(34)
A = chr(39)


def test_text_position_is_not_executable():
    result = classify("<h1>Hello NEEDLE</h1>", "NEEDLE")
    assert result.kind == "text"
    assert result.executable is False


def test_markup_in_text_position_is_executable():
    result = classify("<p>NEEDLE</p>", "<img src=x onerror=1>")
    assert result.kind == "absent"          # the literal string is not there
    result = classify("<p><img src=x onerror=1></p>", "<img src=x onerror=1>")
    assert result.kind == "markup"
    assert result.executable is True


def test_script_code_position_is_executable():
    result = classify("<script>var s = NEEDLE;</script>", "NEEDLE")
    assert result.kind == "script"
    assert result.executable is True


def test_script_string_position_needs_a_quote_escape():
    result = classify("<script>var s = " + Q + "NEEDLE" + Q + ";</script>", "NEEDLE")
    assert result.kind == "script"
    assert result.executable is False


def test_url_attributes_are_named_even_unquoted():
    unquoted = classify("<a href=NEEDLE>x</a>", "NEEDLE")
    quoted = classify("<a href=" + Q + "NEEDLE" + Q + ">x</a>", "NEEDLE")
    assert unquoted.kind == "url_attribute"
    assert quoted.kind == "url_attribute"


def test_a_plain_attribute_is_not_a_url():
    result = classify("<div data-x=NEEDLE>y</div>", "NEEDLE")
    assert result.kind == "attribute"
    assert result.executable is False


def test_comments_are_reported_as_comments():
    result = classify("<!-- NEEDLE -->", "NEEDLE")
    assert result.kind == "comment"
    assert result.executable is False


def test_style_blocks_are_executable():
    result = classify("<style>body{background:NEEDLE}</style>", "NEEDLE")
    assert result.kind == "style"
    assert result.executable is True


def test_an_absent_needle_is_stated_not_guessed():
    result = classify("<h1>nothing here</h1>", "NEEDLE")
    assert result.kind == "absent"
    assert result.executable is False


def test_verdict_returns_the_pair_the_finding_carries():
    ok, why = verdict(Reflection("script", True, "code position"))
    assert ok is True and why == "code position"
    ok, why = verdict(Reflection("text", False, "text position"))
    assert ok is False and why == "text position"


def test_the_excerpt_shows_the_surroundings():
    result = classify("<div>" + "x" * 60 + "NEEDLE" + "y" * 60 + "</div>", "NEEDLE")
    assert "NEEDLE" in result.excerpt
    assert len(result.excerpt) < 120

def test_a_payload_that_closes_the_attribute_is_executable():
    # The value is still open when the payload arrives; the payload itself ends it.
    landing = classify('<input value=""><lhx1>">', Q + "><lhx1>")
    assert landing.executable
    assert landing.kind == "attribute"
    assert "closed the quoted attribute" in landing.reason


def test_markup_anywhere_in_the_payload_is_executable():
    # ">"><svg>" does not start with <, and per-character tests missed it.
    landing = classify("<p>hello " + Q + "><lhx1></p>", Q + "><lhx1>")
    assert landing.executable
    assert landing.kind == "markup"
