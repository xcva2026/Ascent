"""Sitemap parsing: the part of a site that is written down but not linked.

A crawler follows links. A sitemap lists URLs that nobody links to - the
product pages behind a search form, the articles an index page paginates past,
the routes a JavaScript app never puts in an anchor. Reading it is cheap: one or
two requests for hundreds of real URLs.

Two documents are understood, because one nests inside the other:

* ``<urlset>``      - the URLs, each with an optional ``lastmod``;
* ``<sitemapindex>`` - other sitemaps, which is how a large site splits the list.

``lastmod`` is what makes an incremental scan possible: only the pages that
changed since the last run need looking at.
"""

from __future__ import annotations

import gzip
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

__all__ = ["Sitemap", "decode", "parse", "recent", "urls"]

#: Sitemaps nest, so recursion needs a stop. Three levels covers the largest
#: sites that use an index of indexes; deeper is a sign of a broken generator.
MAX_DEPTH = 3

_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
_LASTMOD = re.compile(r"<lastmod>\s*([^<\s]+)\s*</lastmod>", re.I)
_URL_BLOCK = re.compile(r"<url>(.*?)</url>", re.I | re.S)
_SITEMAP_BLOCK = re.compile(r"<sitemap>(.*?)</sitemap>", re.I | re.S)


@dataclass(slots=True)
class Sitemap:
    """What one document said: page URLs, and where to look next."""

    urls: list[tuple[str, str]] = field(default_factory=list)   # (url, lastmod)
    sitemaps: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not self.urls and not self.sitemaps


def decode(raw: bytes | str) -> str:
    """Bytes to text, transparently gunzipping a .xml.gz body."""
    if isinstance(raw, str):
        return raw
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except OSError:
            return ""
    return raw.decode("utf-8", "replace")


def parse(text: str) -> Sitemap:
    """Read a sitemap or sitemap index. Malformed input yields an empty result."""
    out = Sitemap()
    if not text or "<" not in text:
        return out
    for block in _SITEMAP_BLOCK.findall(text):
        found = _LOC.search(block)
        if found:
            out.sitemaps.append(found.group(1))
    for block in _URL_BLOCK.findall(text):
        found = _LOC.search(block)
        if not found:
            continue
        modified = _LASTMOD.search(block)
        out.urls.append((found.group(1), modified.group(1) if modified else ""))
    return out


def _when(stamp: str) -> datetime | None:
    text = (stamp or "").strip()
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S"):
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def recent(pairs: list[tuple[str, str]], days: int,
           *, now: datetime | None = None) -> list[tuple[str, str]]:
    """Keep the entries modified within the window; undated entries are kept.

    A missing lastmod is not evidence of an old page. Dropping it would make the
    incremental mode silently narrower than a full one, which is the failure that
    is hardest to notice.
    """
    if days <= 0:
        return list(pairs)
    moment = now or datetime.now(timezone.utc)
    cutoff = moment - timedelta(days=days)
    kept: list[tuple[str, str]] = []
    for url, stamp in pairs:
        when = _when(stamp)
        if when is None or when >= cutoff:
            kept.append((url, stamp))
    return kept


def urls(pairs: list[tuple[str, str]], scope, limit: int) -> list[str]:
    """Deduplicated, in-scope URLs up to a cap; robots rules still apply later."""
    seen: set[str] = set()
    out: list[str] = []
    for url, _stamp in pairs:
        if url in seen:
            continue
        seen.add(url)
        if not scope.allows(url):
            continue
        out.append(url)
        if len(out) >= limit:
            break
    return out
