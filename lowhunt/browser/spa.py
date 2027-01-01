"""Routes that only exist in the browser (F1).

A server-side crawl sees the links in the HTML. A rendered page additionally has
the links its scripts created, and the history API calls that move between views
without a request. Both are readable from the rendered DOM plus the inline
scripts, which is why rendering is worth a browser at all.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

#: history.pushState(...), history.replaceState(...), location.assign(...)
_CALL = re.compile(
    r"(?:history\.(?:pushState|replaceState)|location\.(?:assign|replace))"
    r"\s*\(([^)]{0,400})\)"
    r"|location\.href\s*=\s*([^;\n]{0,300})"
)
#: only path-shaped arguments: pushState(state, title, url) has empties in it
_QUOTED = re.compile(
    r"[\x27\x22](/(?:[^\x27\x22]{0,199})|https?://[^\x27\x22]{0,200})[\x27\x22]"
)


class _Links(HTMLParser):
    """Collect href-like attributes from a rendered document."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        for name, value in attrs:
            if name in ("href", "data-route", "data-href") and value:
                self.hrefs.append(value)


def discover(html: str, base: str) -> list[str]:
    """Absolute, same-origin URLs found in a rendered document."""
    parser = _Links()
    try:
        parser.feed(html or "")
    except Exception:  # noqa: S110 - malformed markup is common and not fatal
        pass
    found = list(parser.hrefs)
    for call in _CALL.finditer(html or ""):
        # pushState takes (state, title, url): only the url-shaped argument counts.
        # The second alternative is the plain assignment form.
        arguments = call.group(1) or call.group(2) or ""
        for match in _QUOTED.finditer(arguments):
            value = match.group(1).strip()
            if " " not in value and "," not in value:
                found.append(value)

    origin = urlsplit(base).netloc.lower()
    out: list[str] = []
    for raw in found:
        if raw.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        absolute = urljoin(base, raw)
        if urlsplit(absolute).netloc.lower() != origin:
            continue
        if absolute not in out:
            out.append(absolute)
    return out


__all__ = ["discover"]