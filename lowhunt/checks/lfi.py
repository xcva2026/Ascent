"""Path traversal / local file inclusion.

The probe asks for a well-known file through the parameter and then looks for
content that only that file contains. Two conditions keep it honest:

* the file signature must be absent from the baseline page (a tutorial ABOUT
  /etc/passwd must not trip this);
* traversal payloads are tried in plain and encoded form, because the first one
  failing usually means a filter is present, not that the code is safe.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import (
    LFI_SIGNATURES,
    baseline_text,
    budget_for,
    page_budget,
    find_signature,
    injectable,
    quote_of,
)
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import with_params

PAYLOADS: tuple[str, ...] = (
    "../../../../../../etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "....//....//....//....//etc/passwd",
    "..\\..\\..\\..\\..\\windows\\win.ini",
    "/etc/passwd",
)


@register
class PathTraversalCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-LFI-001",
        name="Path traversal reads a local file",
        severity=Severity.HIGH,
        summary=(
            "A parameter that looks like a file or page selector returns the "
            "contents of a system file when traversal sequences are supplied. This "
            "is local file inclusion: it leaks configuration and secrets directly, "
            "and on most stacks it is one step from code execution."
        ),
        remediation=(
            "Resolve the requested name against an allow-list of identifiers and map "
            "it to a path server-side; reject any input containing a separator or a "
            "dot segment. Run the process with the least filesystem privilege."
        ),
        cwe=("CWE-22", "CWE-98"),
        owasp=("A01:2021", "A03:2021"),
        tags=("lfi", "injection", "filesystem"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        base = baseline_text(subject.snapshot)
        # Per page, under a ceiling. A single counter per target was spent by the
        # pages the crawl reached first, which is how a lab page with a working
        # traversal stopped being probed the moment the lab grew one more page.
        budget = page_budget(ctx, "lfi", subject.url, 2)
        for name in names:
            for payload in PAYLOADS:
                # budget counts requests, not URLs: a site with 40 parameterised
                # pages must not multiply five payloads by forty
                if not budget.take():
                    return []
                snap = await ctx.get(with_params(subject.url, {name: payload}), cache=False)
                body = baseline_text(snap)
                if not body:
                    continue
                found = find_signature(body, LFI_SIGNATURES)
                if not found:
                    continue
                if find_signature(base, LFI_SIGNATURES):
                    continue
                label, matched = found
                return [self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter " + name + " returned the contents of a " + label
                        + " file when a traversal sequence was supplied."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, matched) or matched,
                        matched=(payload, matched),
                        note="signature '" + matched + "' absent from the baseline page",
                    ),
                    slot="lfi:" + name,
                    title="Local file inclusion in " + name,
                )]
        return []


__all__ = ["PathTraversalCheck"]
