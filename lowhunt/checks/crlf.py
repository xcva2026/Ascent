"""CRLF injection into response headers.

Splitting a response requires the server to reflect a parameter into a header
without stripping CR/LF. The probe appends a header line after the value and then
looks for that header in the response - either parsed into headers (Python would
fold it) or visible in the raw text.

Both single-encoded and double-encoded payloads are tried: the first catches the
common "decode once, concatenate" bug, the second catches the filter that strips
%0d%0a but not its encoded form.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import budget_for, page_budget, injectable
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity


@register
class HeaderInjectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CRL-001",
        name="CRLF injection into a response header",
        severity=Severity.MEDIUM,
        summary=(
            "A parameter is concatenated into a response header without stripping "
            "CR/LF, so an injected line becomes a header of its own. That enables "
            "response splitting, cache poisoning, cookie planting and, with a "
            "reflected body, script injection without a script sink."
        ),
        remediation=(
            "Strip CR, LF and NUL from anything placed in a header, and reject the "
            "request instead of sanitising when the value cannot be trusted. Prefer "
            "framework helpers that encode header values for you."
        ),
        cwe=("CWE-113", "CWE-93"),
        owasp=("A03:2021",),
        tags=("crlf", "injection", "headers"),
        cost=5,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        # Per page, under a ceiling: two encodings times the parameters on one page.
        # The per-target counter this replaces was spent in crawl order, so a page
        # reached late was never probed - the same defect found in five other checks.
        budget = page_budget(ctx, "crlf", subject.url, 4, pages=24)
        token = ctx.fresh_token("crlf")
        for name in names:
            for encoded in ("%0d%0a", "%250d%250a"):
                if not budget.take():
                    return []
                url = _splice(subject.url, name, encoded + "X-Lowhunt-Probe:%20" + token)
                snap = await ctx.get(url, cache=False)
                if snap is None:
                    continue
                # Only the parsed header block counts. A page that echoes the
                # payload into its body is a reflection - already reported by
                # LH-XSS-001 - and treating it as header injection is how this
                # check would start lying.
                header = snap.header("x-lowhunt-probe")
                if token not in header:
                    continue
                return [self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter " + name + " is placed into a response header "
                        "verbatim: an injected CRLF produced the header "
                        "X-Lowhunt-Probe in the response."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response="header: x-lowhunt-probe: " + header,
                        matched=(token,),
                        note="payload used " + encoded + " line separator",
                    ),
                    slot="crlf:" + name,
                    title="CRLF header injection in " + name,
                )]
        return []


def _splice(url: str, name: str, raw_value: str) -> str:
    """Replace a parameter with an already-encoded value, without re-encoding."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    rebuilt = []
    for key, value in pairs:
        if key == name:
            rebuilt.append(key + "=" + raw_value)
        else:
            rebuilt.append(key + "=" + value)
    return parts.scheme + "://" + parts.netloc + parts.path + "?" + "&".join(rebuilt)


__all__ = ["HeaderInjectionCheck"]
