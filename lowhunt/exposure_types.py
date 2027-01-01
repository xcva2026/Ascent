from __future__ import annotations

from typing import NamedTuple


class Console(NamedTuple):
    id: str
    product: str
    path: str
    markers: tuple[bytes, ...]
    severity: str
    tag: str
    severity_source: str = "handwritten"
    signal: str = "data"
    #: body regexes for templates whose matcher is a pattern rather than a word
    patterns: tuple[bytes, ...] = ()
    #: rows that all probe the same URL (fingerprints, path "/") share one fetch
    cached: bool = False
    #: (header name, value regex) pairs: technology fingerprints that answer in a
    #: header rather than the body. Any one match is evidence.
    headers: tuple[tuple[bytes, bytes], ...] = ()


#: Vocabulary every page contains. A fingerprint that survives stripping these and
#: still has a token of five characters or more names a product; anything else is
#: markup and matches the whole internet (twelve such rows fired on one real site).
GENERIC_TOKENS = frozenset((
    "form", "meta", "script", "link", "div", "span", "input", "html", "body",
    "head", "title", "style", "table", "iframe", "img", "button", "select",
    "action", "http", "equiv", "class", "name", "type", "href", "src", "content",
    "charset", "text", "language", "javascript", "viewport", "utf", "width",
    "height", "value", "rel", "target", "method",
))


def _tokens(pattern: bytes) -> list[str]:
    text = pattern.decode("utf-8", "replace").lower()
    cleaned = "".join(char if char.isalnum() else " " for char in text)
    #: three characters, not five: "<ng-app" is AngularJS and its only token is
    #: "app". The generic vocabulary is what keeps this from collapsing into noise.
    return [token for token in cleaned.split()
            if len(token) >= 3 and token not in GENERIC_TOKENS]


def names_a_product(entry: "Console") -> bool:
    """False when a catalogue row can only ever match generic markup.

    Two kinds of pattern are specific: one that names a product (a token outside
    the markup vocabulary), and one that carries content evidence instead of
    markup - the LFI rows match `root:.*:0:0:`, which is a passwd file, not a tag.
    """
    if entry.markers or entry.headers:
        return True
    for pattern in entry.patterns or ():
        if _tokens(pattern):
            return True
        if "<" not in pattern.decode("utf-8", "replace"):
            return True
    return False


__all__ = ["Console", "GENERIC_TOKENS", "names_a_product"]