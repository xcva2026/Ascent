"""Admin/debug consoles exposed without authentication.

Generated from lowhunt.exposure_catalog: one class per product, each requiring
every marker for that product to appear in the body. A generic login page is not
evidence; the marker list is what makes the finding defensible.
"""

from __future__ import annotations

import re as _re
from typing import Iterable

from lowhunt import auth
from lowhunt.authstate import compare
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.exposure_types import names_a_product
from lowhunt.exposure_catalog import CONSOLES
from lowhunt.exposure_types import Console
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target


def _summary(entry: Console, capped: bool) -> str:
    """Wording that matches what actually matched.

    The same machinery serves the 45 handwritten console rows and 8,228 imported
    templates, and "the console is reachable" reads wrong for a row that is really
    an LFI signature - the first full-profile run said "linux-lfi-fuzzing answers
    with its own page", which is close to meaningless. Imported rows describe the
    match instead: this is the signature the template looks for, nothing more.
    """
    if capped:
        return (
            "GET " + entry.path + " matched the signature of the imported template "
            "'" + entry.product + "' (its markers are present in the response). "
            "That is the pattern the upstream template looks for, not proof that an "
            "interface skips authentication; the grade is capped accordingly."
        )
    return (
        entry.product + " answers with its own page and every product-specific "
        "marker is present. That proves the interface is reachable, not that it "
        "skips authentication."
    )




class ConsoleExposure(TargetCheck):
    """Base class; concrete classes are generated below, one per catalogue row."""

    entry: Console

    meta = CheckMeta(
        id="LH-EXP-000", name="console exposure", severity=Severity.LOW,
        summary="placeholder", remediation="placeholder", cost=1,
        tags=("exposure",), cwe=("CWE-284",), owasp=("A01:2021",),
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        entry = self.entry
        if not names_a_product(entry):
            #: <form action= matches every page on the internet; reporting it is how
            #: a catalogue loses credibility (twelve such rows on one real site)
            return []
        url = subject.root.rstrip("/") + entry.path
        # Technology rows all probe the same URL (" / "), so they share one fetch;
        # path rows keep cache=False so a 404 for one product cannot mask another.
        snap = await ctx.get(url, cache=entry.cached)
        if snap is None or snap.error or snap.status >= 400:
            return []
        body = snap.body or b""
        missing = [marker for marker in entry.markers if marker.lower() not in body.lower()]
        if missing:
            return []
        if entry.patterns:
            # MULTILINE: a template pattern may be anchored at a line start
            # ("^ipTIME"), which is how the value appears in a header block.
            if not any(_re.search(pattern, body, _re.I | _re.S | _re.M)
                       for pattern in entry.patterns):
                return []
        if entry.headers:
            header_hit = any(
                _re.search(pattern,
                           snap.header(name.decode("latin-1")
                                       if isinstance(name, bytes) else name)
                               .encode("latin-1"),
                           _re.I)
                for name, pattern in entry.headers
            )
            if not header_hit:
                return []
        proven = await self._prove_unauthenticated(ctx, url)
        if proven is not None:
            return [proven]
        capped = entry.severity_source != "handwritten"
        return [self.finding(
            url=subject.root.rstrip("/") + entry.path,
            summary=_summary(entry, capped),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=body[:240].decode("utf-8", "replace"),
                matched=tuple(m.decode("utf-8", "replace") for m in entry.markers),
            ),
            slot="console:" + entry.path,
            title=entry.product + " console reachable",
            severity_source=entry.severity_source,
            evidence_signal=entry.signal,
        )]

    async def _prove_unauthenticated(self, ctx: CheckContext, url: str) -> Finding | None:
        """Ask the same URL without the session; report only a same-page answer.

        Runs only when a login was configured - without one there is nothing to
        compare against, and the row stays a fingerprint. The verdict shape is
        owned by lowhunt.authstate; this method only turns an "unprotected"
        answer into a finding, and stays silent for protected and unknown.
        """
        try:
            configured = auth.settings(ctx.config)
        except Exception:  # noqa: S110 - a bad auth block is reported elsewhere
            return None
        if not configured:
            return None

        comparison = await compare(ctx, url)
        if not comparison.unprotected:
            return None
        return self.finding(
            url=url,
            summary=(
                self.entry.product + " answers identically with and without a session "
                f"(similarity {comparison.similarity:.2f}); the interface does not "
                "require authentication."
            ),
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=f"GET {url} (with session) -> {comparison.authenticated_status}\n"
                        f"GET {url} (anonymous)    -> {comparison.anonymous_status}",
                response="same body within the similarity threshold",
                matched=(self.entry.product,),
                note="anonymous response was 200 and matched the authenticated body",
            ),
            slot="console-noauth:" + self.entry.path,
            title=self.entry.product + " console without authentication",
            severity_source="confirmed-anonymous",
            evidence_signal=self.entry.signal,
            similarity=round(comparison.similarity, 3),
        )


def _build(entry: Console) -> type[ConsoleExposure]:
    cls = type(
        "Exposure" + entry.id.replace("-", ""),
        (ConsoleExposure,),
        {
            "entry": entry,
            "meta": CheckMeta(
                id=entry.id,
                # "Jenkins script console console exposed" is what happens when the
                # row's product already ends in "console".
                name=entry.product + (" exposed" if entry.product.lower().endswith("console")
                                      else " console exposed"), 
                severity=Severity[entry.severity],
                summary=("The " + entry.product + " interface answers without an auth "
                         "challenge. These consoles expose configuration, credentials or "
                         "command execution depending on the product."),
                remediation=("Put the console behind SSO or an IP allow-list, or remove it "
                             "from the public listener entirely."),
                cwe=("CWE-284", "CWE-306"),
                owasp=("A01:2021", "A05:2021"),
                tags=(entry.tag, "exposure", "admin"),
                cost=1,
            ),
        },
    )
    return register(cls)


GENERATED: tuple[type[ConsoleExposure], ...] = tuple(_build(entry) for entry in CONSOLES)

__all__ = ["ConsoleExposure", "GENERATED"]
