"""postMessage listener without an origin check.

A message listener is a public API: any page that can get a handle on this window
may call it. The origin check is the only thing that decides whether the sender is
trusted, so a listener without one accepts data from anywhere.

The check reads the page own script. It cannot execute the handler, and it does
not claim the handler is exploitable - it reports that the only gate is missing,
which is what makes the sink reachable.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Ways a page subscribes to messages.
LISTENERS = (
    ("addEventListener", r"addEventListener\s*\(\s*[\"\']message[\"\']"),
    ("onmessage", r"\.onmessage\s*="),
)

#: What a listener compares before trusting the sender.
ORIGIN_CHECK = re.compile(r"\.origin\b|eventOrigin|expectedOrigin", re.I)

#: How much of the handler body to read. A listener longer than this has its own
#: structure, and a check that guesses further is guessing.
HANDLER_WINDOW = 700


def unguarded(script: str) -> tuple[str, str] | None:
    """(listener label, snippet) for the first message listener with no origin check."""
    for label, pattern in LISTENERS:
        for match in re.finditer(pattern, script):
            body = script[match.start():match.start() + HANDLER_WINDOW]
            if ORIGIN_CHECK.search(body):
                continue
            return label, " ".join(body.split())[:300]
    return None


@register
class PostMessageOriginCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-PROTO-001",
        name="postMessage listener without an origin check",
        severity=Severity.MEDIUM,
        summary=(
            "A message listener handles data from any origin: the handler never "
            "compares event.origin against a trusted value. Whatever the handler does "
            "with the payload - writing it into the DOM, loading a URL, calling an API - "
            "it does on behalf of whoever sent the message."
        ),
        remediation=(
            "Compare event.origin against an explicit allowlist before reading "
            "event.data, and answer with a specific targetOrigin instead of a wildcard. "
            "Treat the payload as untrusted input even after the origin check."
        ),
        cwe=("CWE-940", "CWE-346"),
        owasp=("A03:2021",),
        tags=("postmessage", "client-side", "cors"),
        cost=0,
    )

    MAX_SCRIPTS = 8

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        scripts = tuple(getattr(subject, "inline_js", ()) or ())[:self.MAX_SCRIPTS]
        for script in scripts:
            found = unguarded(script)
            if found is None:
                continue
            label, snippet = found
            return [self.finding(
                url=subject.url,
                summary=(
                    "A " + label + " handler for message events never checks "
                    "event.origin, so any page holding a reference to this window can "
                    "drive it. The handler body is the attack surface: it receives "
                    "attacker-chosen data with no gate in front of it."
                ),
                confidence=Confidence.FIRM,
                evidence=Evidence(
                    request=subject.snapshot.request.render(),
                    response=snippet,
                    matched=(label, "no event.origin comparison"),
                    note="handler text within " + str(HANDLER_WINDOW) + " characters "
                         "contains no origin comparison",
                ),
                slot="proto:" + label,
                title="postMessage handler accepts messages from any origin",
                listener=label,
            )]
        return []

