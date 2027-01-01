"""A 30-line check plugin, loaded from outside the package.

Install it as an entry point, or point LOWHUNT_PLUGINS at this file:

    LOWHUNT_PLUGINS=examples/plugin_demo.py python -m lowhunt list-checks | tail -3

The contract is the same one the built-in checks use: subclass, declare meta,
register. Nothing here reaches into lowhunt internals - if it needed to, the
contract would be wrong.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity


@register
class DemoGeneratorHeaderCheck(ObservationCheck):
    """Example: a page that names its generator in a header and in the body."""

    meta = CheckMeta(
        id="LH-PLG-001",
        name="Generator header and body agree (demo plugin)",
        severity=Severity.INFO,
        summary=("Both the X-Generator header and a generator meta tag name the same "
                 "product. That is a fingerprint, not a vulnerability."),
        remediation="Remove the generator banner if the stack is not public knowledge.",
        tags=("fingerprint", "plugin"),
        cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        header = subject.snapshot.header("x-generator") or ""
        if not header:
            return
        if header.lower() not in subject.snapshot.text(20_000).lower():
            return
        yield self.finding(
            url=subject.url,
            summary="Generator banner %r appears in both the header and the body." % header,
            confidence=Confidence.FIRM,
            evidence=Evidence(response=subject.snapshot.render_response(160)),
        )
