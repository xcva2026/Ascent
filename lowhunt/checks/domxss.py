"""DOM XSS: a sink fed by a source, read out of the page own script.

No browser is involved and none is needed: the question is textual, and the
answer is a pair. A source is somewhere attacker-influenced text enters the
page; a sink is somewhere it becomes markup or code. When both appear close
together in one script, the page has a DOM XSS candidate.

The finding says candidate, and the confidence says firm rather than confirmed,
because the last step - does the browser really parse it - depends on runtime
state this check does not execute.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

#: Where attacker-influenced text enters a page.
SOURCES = (
    ("location", r"location\.(?:hash|search|href)"),
    ("document url", r"document\.(?:URL|documentURI|referrer)"),
    ("window.name", r"window\.name"),
    ("postMessage data", r"(?:event|evt|e|msg|message)\.data"),
)

#: Where text becomes markup or code.
SINKS = (
    ("innerHTML", r"\.innerHTML\s*="),
    ("outerHTML", r"\.outerHTML\s*="),
    ("document.write", r"document\.write(?:ln)?\s*\("),
    ("insertAdjacentHTML", r"insertAdjacentHTML\s*\("),
    ("eval", r"\beval\s*\("),
)

#: How far back to look for the source. A taint that travels further than this is
#: not a pattern a text scan can follow, and pretending otherwise is how a
#: scanner earns its false positives.
WINDOW = 300


def pair(script: str) -> tuple[str, str, str] | None:
    """(source label, sink label, snippet) for the first sink fed by a source."""
    for sink_label, sink_pattern in SINKS:
        for match in re.finditer(sink_pattern, script):
            # The source is usually to the RIGHT of the sink: the assignment reads
            # "sink = source". Looking only backwards found the rare tainted-variable
            # form and missed every inline one.
            start = max(0, match.start() - WINDOW // 3)
            window = script[start:match.start()] + script[match.end():match.end() + WINDOW]
            for source_label, source_pattern in SOURCES:
                if re.search(source_pattern, window):
                    snippet = script[start:match.end() + 80]
                    return source_label, sink_label, " ".join(snippet.split())[:300]
    return None


@register
class DomXssSinkCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-DOMX-001",
        name="DOM XSS sink fed by a page source",
        severity=Severity.MEDIUM,
        summary=(
            "A script on the page writes attacker-influenceable text into a markup or "
            "code sink: the source (location.hash, document.referrer, postMessage data) "
            "sits within a few statements of innerHTML, document.write or eval. Whether "
            "the browser really parses the value depends on runtime state, so this is "
            "reported as a candidate that needs one manual confirmation."
        ),
        remediation=(
            "Never pass a source into a markup sink. Use textContent for text, build "
            "nodes with createElement, sanitise with a maintained library when rich "
            "HTML is genuinely required, and validate message.origin in postMessage "
            "handlers."
        ),
        cwe=("CWE-79",),
        owasp=("A03:2021",),
        tags=("xss", "client-side", "dom"),
        cost=0,
    )

    MAX_SCRIPTS = 6

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        scripts = tuple(getattr(subject, "inline_js", ()) or ())[:self.MAX_SCRIPTS]
        if not scripts:
            return []
        findings: list[Finding] = []
        for sink_seen in {(pair(script) or ("", "", ""))[1] for script in scripts}:
            if not sink_seen:
                continue
            for script in scripts:
                found = pair(script)
                if not found or found[1] != sink_seen:
                    continue
                source, sink, snippet = found
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        "An inline script feeds " + sink + " from " + source
                        + ": that is a DOM XSS candidate. Confirm once in a browser "
                        "before filing it as exploitable."
                    ),
                    confidence=Confidence.FIRM,
                    evidence=Evidence(
                        request=subject.snapshot.request.render(),
                        response=snippet,
                        matched=(source, sink),
                        note="source and sink within " + str(WINDOW) + " characters",
                    ),
                    slot="domx:" + sink,
                    title="DOM XSS candidate: " + sink + " fed by " + source,
                    source=source,
                    sink=sink,
                ))
                break
        return findings

