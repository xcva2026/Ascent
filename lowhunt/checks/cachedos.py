"""Web cache deception.

The attack: a caching layer stores a response for ``/account/profile.css``
because the extension looks static, while the origin still answers with the
authenticated profile page. An attacker then requests that URL and receives
whatever the *last* victim's cache entry held.

Detection is a single differential probe per page: request the page URL with a
static-looking suffix and check whether the origin still answers with the page.
If it does, the origin is not distinguishing "page" from "asset", and whether
the cache follows is configuration - a question for the operator, but a
reportable risk either way.

Only a handful of pages are probed per target: the behaviour is a property of the
routing layer, not of individual pages.
"""

from __future__ import annotations

import difflib
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_STATIC_SUFFIXES = (".css", ".js", ".png", ".ico")
_SIMILARITY = 0.85


def _similar(a: str, b: str, window: int = 1200) -> float:
    if not a or not b:
        return 0.0
    return difflib.SequenceMatcher(None, a[:window], b[:window]).ratio()


@register
class CacheDeceptionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CAC-003",
        name="Origin serves dynamic page for a static-looking path",
        severity=Severity.MEDIUM,
        summary=(
            "Appending a static extension to a page URL still returns that page. "
            "Where a CDN or reverse proxy decides cacheability from the URL suffix, "
            "this lets an attacker prime the cache with their own authenticated view "
            "of the page and then read it back - or, in the other direction, read a "
            "victim's."
        ),
        remediation=(
            "Decide cacheability from the response, not the request: send "
            "`Cache-Control: private, no-store` on every authenticated document, and "
            "configure the cache to honour it rather than to key on file extension. "
            "Return 404 for a page path with a static extension appended."
        ),
        cwe=("CWE-525", "CWE-524"),
        owasp=("A05:2021",),
        tags=("cache", "misconfig"),
        cost=10,
    )

    #: routing behaviour is a property of the site, not of each page. Four was the
    #: old budget and it starved whichever page the crawl reached last: on a
    #: six-page lab that was the one page with the hole (BUSL 4/5). Eight keeps a
    #: single probe per page on sites this size without becoming a crawl.
    MAX_PROBES = 8

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html or snap.status != 200:
            return []
        parts = urlsplit(subject.url)
        base = parts.path.rstrip("/") or "/"
        if base == "/":
            return []                       # probing the homepage proves nothing it
        if any(base.endswith(suffix) for suffix in _STATIC_SUFFIXES):
            return []

        # Claim only once we know we will probe. Taking a slot before the early
        # returns let the homepage spend one of four, which then starved whichever
        # page the crawl reached last - on a five-page site that was the page that
        # actually had the hole.
        if not ctx.claim("cache-deception.probes", self.MAX_PROBES):
            return []

        marker = ctx.fresh_token("cd")
        probe_path = f"{base}/{marker}.css"
        probe_url = f"{parts.scheme}://{parts.netloc}{probe_path}"

        probe = await ctx.get(probe_url, cache=False)
        if probe is None or probe.error or probe.status != 200:
            return []
        if not probe.is_html:
            return []
        if probe.content_type == subject.snapshot.content_type and _similar(
            subject.text, probe.text()
        ) < _SIMILARITY:
            return []

        ratio = _similar(subject.text, probe.text())
        if ratio < _SIMILARITY:
            return []

        return [self.finding(
            url=probe_url,
            summary=(
                f"`{probe_path}` returns the page at `{base}` "
                f"({ratio:.0%} similar), despite the static extension."
            ),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=probe.request.render(),
                response=probe.render_response(400),
                matched=(f"content-type: {probe.content_type}", f"similarity: {ratio:.2f}"),
                note=(
                    "Confirms the origin ignores the extension. Whether a shared "
                    "cache stores it depends on the CDN configuration - check for "
                    "an `X-Cache`/`CF-Cache-Status` header and test with two "
                    "distinct sessions before calling it exploitable."
                ),
            ),
            slot=f"cache-deception:{base}",
        )]
