"""Attack surface inventory: what the application actually exposes.

The crawler follows links; this module reads the things links do not show:

* fetch/axios/XMLHttpRequest URLs inside inline and external scripts;
* form actions and their parameter names;
* directory listing entries;
* sitemap URLs the crawler already ingests.

The inventory is reported, not probed twice: it exists so a reader can see which
endpoints the scan knew about, and so the next run has seeds. Nothing here sends
a request of its own.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from lowhunt.requestgraph import Graph


def _graph() -> Graph:
    return Graph()

_JS_URL = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|delete)|open)\(\s*["']([^"'\s]{2,200})["']""",
    re.I,
)
_JS_PATH = re.compile(r"""["'](/[a-zA-Z0-9_./\-]{2,120}(?:\?[^"'\s]{0,120})?)["']""")
_ABS = re.compile(r"""["'](https?://[^"'\s<>]{6,200})["']""", re.I)
#: (?<!:) keeps the // of an absolute URL from starting a comment.
_COMMENT = re.compile(r"(?<!:)//[^\n]*|/\*.*?\*/", re.S)


@dataclass(slots=True)
class Surface:
    endpoints: dict[str, set[str]] = field(default_factory=dict)   # path -> methods/kinds
    #: Who links to whom. Built here because this is where every edge is noticed.
    graph: "Graph" = field(default_factory=lambda: _graph())
    params: set[str] = field(default_factory=set)
    js_files: set[str] = field(default_factory=set)
    forms: int = 0

    def add(self, url: str, kind: str = "link") -> None:
        if not url or len(url) > 300:
            return
        parts = urlsplit(url)
        key = parts.path + (("?" + parts.query) if parts.query else "")
        if not key or len(self.endpoints) > 400:
            return
        self.endpoints.setdefault(key, set()).add(kind)
        for pair in parts.query.split("&"):
            name = pair.split("=", 1)[0]
            if name and len(name) < 60:
                self.params.add(name)

    def as_dict(self) -> dict[str, object]:
        rows = []
        for path, kinds in sorted(self.endpoints.items()):
            rows.append({"path": path, "kinds": sorted(kinds)})
        return {
            "graph": self.graph.as_dict(),
            "endpoints": rows[:300],
            "endpoint_count": len(rows),
            "params": sorted(self.params)[:200],
            "js_files": sorted(self.js_files)[:100],
            "forms": self.forms,
        }


def script_endpoints(text: str, base_url: str, origin: str) -> list[tuple[str, str]]:
    """(url, kind) pairs a script points at, for inline and external scripts alike.

    Commented-out code is stripped before matching: a URL that only survives in a
    comment was deleted from the build, and advertising it puts a dead endpoint in
    the inventory that every later probe pays for.
    """
    cleaned = _COMMENT.sub(" ", text)
    found: list[tuple[str, str]] = []
    for match in _JS_URL.finditer(cleaned):
        found.append((urljoin(base_url, match.group(1)), "js-call"))
    for match in _JS_PATH.finditer(cleaned):
        found.append((urljoin(base_url, match.group(1)), "js-path"))
    for match in _ABS.finditer(cleaned):
        candidate = match.group(1)
        if urlsplit(candidate).netloc == urlsplit(origin).netloc:
            found.append((candidate, "js-abs"))
    return found


def _path(url: str) -> str:
    """The part of a URL the graph keys on: path plus query, no scheme or host."""
    parts = urlsplit(url)
    return parts.path + (("?" + parts.query) if parts.query else "")


def _note(surface: Surface, source: str, target: str, kind: str) -> None:
    """Record an endpoint and the edge that led to it."""
    surface.add(target, kind)
    surface.graph.add(_path(source), _path(target), kind)


def harvest(observation, origin: str, surface: Surface) -> None:
    """Fold one page links, scripts and forms into the inventory and the graph.

    Links are recorded even though they were not probed here: the inventory is
    what the application exposes, not what the crawl had budget left to fetch.
    Without this, an API path is only in the inventory when the page budget
    happened to reach it, and every rule that reads the API list silently falls
    back to the home page.
    """
    for link in getattr(observation, "links", ()) or ():
        absolute = urljoin(observation.url, link)
        if urlsplit(absolute).netloc == urlsplit(origin).netloc:
            _note(surface, observation.url, absolute, "link")
    for script in getattr(observation, "scripts", ()) or ():
        absolute = urljoin(observation.url, script)
        if urlsplit(absolute).netloc == urlsplit(origin).netloc:
            surface.js_files.add(urlsplit(absolute).path)
    for script in getattr(observation, "inline_js", ()) or ():
        for url, kind in script_endpoints(script, observation.url, origin):
            _note(surface, observation.url, url, kind)
    for call in getattr(observation, "xhr", ()) or ():
        # What the page actually called beats what a regex thinks it might.
        _note(surface, observation.url, call, "xhr")
    for form in getattr(observation, "forms", ()) or ():
        surface.forms += 1
        _note(surface, observation.url, urljoin(observation.url, form.action or ""),
              "form")
        for field in getattr(form, "fields", ()) or ():
            if field.name and len(field.name) < 60:
                surface.params.add(field.name)
    _note(surface, observation.url, observation.url, "page")


def listing_entries(body: str, base_url: str) -> list[str]:
    """Pull hrefs out of an autoindex page (nginx/apache directory listing)."""
    if "Index of /" not in body and "Directory listing for" not in body:
        return []
    return [urljoin(base_url, href) for href in re.findall(r'href="([^"?][^"]{0,120})"', body)][:100]


__all__ = ["Surface", "harvest", "listing_entries"]
