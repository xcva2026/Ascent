"""JavaScript source maps published alongside the bundle.

A ``.js.map`` next to a production bundle reconstructs the original sources -
component names, comments, internal API paths, and often the staging hostnames
that were hard-coded before minification. Developers ship it for error reporting
and forget it is a public file.

The check follows the references the page actually makes instead of guessing
paths, so a site without build tooling produces zero requests.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urlsplit, urlunsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: what a real source map looks like at the top level
_MARKERS = (b'"mappings"', b'"sources"', b'"sourcesContent"')


def _map_url(script_url: str) -> str:
    parts = urlsplit(script_url)
    path = parts.path + ".map" if not parts.path.endswith(".map") else parts.path
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


@register
class SourceMapExposureCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-009",
        name="JavaScript source map published",
        severity=Severity.LOW,
        summary=(
            "A `.js.map` file is served next to a production bundle. It reconstructs "
            "the original, unminified sources - internal function and component "
            "names, developer comments, and frequently the staging hosts and API "
            "paths that were inlined before bundling."
        ),
        remediation=(
            "Build without `devtool: 'source-map'` in production (use `hidden-source-"
            "map` and upload maps to your error tracker instead), and deny `*.map` "
            "at the edge."
        ),
        cwe=("CWE-540", "CWE-200"),
        owasp=("A05:2021",),
        tags=("disclosure", "javascript", "build"),
        cost=3,
    )

    #: bundles worth checking per page; more than this is diminishing returns
    MAX_SCRIPTS = 2

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []

        # Only same-origin bundles: a third-party CDN's map is their problem.
        candidates = [
            url for url in subject.scripts
            if url.lower().endswith(".js") and ctx.scope.is_same_origin(url)
        ]
        if not candidates:
            return []

        findings: list[Finding] = []
        for script in candidates[: self.MAX_SCRIPTS]:
            if not ctx.claim("sourcemap.probes", self.MAX_SCRIPTS * 4):
                break
            map_url = _map_url(script)
            probe = await ctx.get(map_url, cache=False, headers={"Accept": "*/*"})
            if probe is None or probe.error or probe.status != 200:
                continue
            body = probe.body[:200_000]
            if not all(marker in body for marker in _MARKERS[:2]):
                continue

            findings.append(self.finding(
                url=map_url,
                summary=f"`{urlsplit(map_url).path}` exposes the source map for its bundle.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=probe.request.render(),
                    response=probe.render_response(500),
                    matched=tuple(m.decode("latin-1") for m in _MARKERS if m in body),
                    note="Schema markers matched, not merely a 200 status.",
                ),
                slot=f"sourcemap:{urlsplit(script).path}",
                title=f"Source map exposed at {urlsplit(map_url).path}",
            ))
        return findings
