"""DOM redirect sinks fed by a URL parameter.

Server-side open redirects are one module over; this one covers the client-side
shape that no server response reveals:

    const next = new URLSearchParams(location.search).get("next");
    location.href = next;

The page returns 200, the server never emits a Location header, and the redirect
only happens in a browser. It is still the same bug for a phishing link - and a
known XSS priming step when the sink is something more dangerous than navigation.

Judgement is deliberately narrow: a finding needs a location sink whose right
hand side references either a live query parameter of this page or one of the
browser location sources. Anything else is a data-flow question this scanner
does not answer, and guessing would produce the kind of finding that teaches a
reader to ignore the tool.
"""

from __future__ import annotations

import re

from lowhunt.checks.base import CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import param_names

_SINK = re.compile(
    r"(?:window[.])?location(?:[.]href)?[ \t]*=[ \t]*([^;\n]+)"
    r"|location[.](?:replace|assign)[ \t]*\([ \t]*([^)\n]+)\)",
)
_SOURCE = re.compile(
    r"location[.](?:search|hash|href)|document[.](?:URL|documentURI|referrer)"
    r"|URLSearchParams|window[.]name",
    re.I,
)
_QUOTED = re.compile(r"['\"]([A-Za-z0-9_\-]{1,40})['\"]")
_ASSIGN = re.compile(r"(?:const|let|var)?[ \t]*([A-Za-z_$][\w$]*)[ \t]*=[ \t]*([^;\n]+)")


@register
class DomRedirectSinkCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-RDR-002",
        name="DOM redirect sink fed by a URL parameter",
        severity=Severity.LOW,
        summary=(
            "Inline script assigns a browser location property from a value that "
            "comes from the URL. The page keeps returning 200 and no Location header "
            "is ever sent, so nothing server-side can see the redirect - but any "
            "crafted link still moves the visitor somewhere else, and the same value "
            "reaching a richer sink is script execution."
        ),
        remediation=(
            "Resolve the destination against an allow-list before assigning it, or "
            "use a server-side redirect that validates the target. Never assign "
            "location.href from raw query input."
        ),
        cwe=("CWE-601", "CWE-79"),
        owasp=("A03:2021", "A01:2021"),
        tags=("redirect", "dom", "xss"),
        cost=0,
    )

    async def run(self, ctx, subject: Observation):
        targets = set(param_names(subject.url))
        findings: list[Finding] = []
        for index, script in enumerate(subject.inline_js or ()):
            findings.extend(self._scan(script, subject, targets, index))
        return findings

    def _scan(self, script: str, subject: Observation, params: set[str], index: int) -> list[Finding]:
        out: list[Finding] = []
        tainted = self._tainted(script, params)
        for match in _SINK.finditer(script):
            expression = (match.group(1) or match.group(2) or "").strip()
            if not expression:
                continue
            uses_location = bool(_SOURCE.search(expression))
            named = {name for name in _QUOTED.findall(expression) if name in params}
            carried: set[str] = set()
            for name, origin in tainted.items():
                if re.search(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])", expression):
                    carried |= origin
            carries_taint = bool(carried) or any(
                re.search(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])", expression)
                for name in tainted
            )
            params_out = sorted(named | carried)
            if not (uses_location or named or carries_taint):
                continue
            trigger = ", ".join(params_out) or (
                ", ".join(sorted(tainted)) if carries_taint else "a location source"
            )
            snippet = " ".join(script.split())[:220]
            out.append(
                self.finding(
                    slot="inline-" + str(index) + "-" + str(match.start()),
                    title="DOM redirect sink fed by URL input",
                    url=subject.url,
                    summary=(
                        "Inline script assigns a location property from " + trigger + ". "
                        "The redirect happens only in the browser, so no server-side "
                        "check can see it, but any crafted link still moves the visitor "
                        "- and a richer sink fed by the same value executes."
                    ),
                    confidence=Confidence.FIRM,
                    evidence=Evidence(
                        request=subject.snapshot.request.render(),
                        matched=(snippet,),
                        note="sink: " + match.group(0).strip()[:120],
                    ),
                    expression=expression[:160],
                    params=params_out,
                    taint=sorted(tainted),
                )
            )
        return out

    @staticmethod
    def _tainted(script: str, params: set[str]) -> dict[str, set[str]]:
        """Variables assigned from location/searchParams/document.URL.

        One hop only, on purpose: a real data-flow analysis belongs in a JS
        engine, and a two-hop approximation would start reporting constants
        that happen to pass through a helper.
        """
        names: dict[str, set[str]] = {}
        for match in _ASSIGN.finditer(script):
            name, rhs = match.group(1), match.group(2)
            quoted = {value for value in _QUOTED.findall(rhs) if value in params}
            if quoted and ".get(" in rhs:
                names[name] = quoted
            elif _SOURCE.search(rhs):
                names.setdefault(name, set())
        return names


_IDENT = re.compile(r"[A-Za-z_$][\w$]*")


def _tainted(script: str, expression: str, params: set[str]) -> set[str] | None:
    """Follow one assignment back to a URL source.

    Returns the parameter names the value came from, or None when the value is
    not traceable to the URL - which is the honest answer for anything this
    scanner cannot see (a function call, a constant, a build-time value).
    """
    if not _IDENT.fullmatch(expression):
        return None
    declaration = re.search(
        r"(?:const|let|var)\s+" + re.escape(expression) + r"\s*=\s*([^;\n]+)", script
    )
    if not declaration:
        return None
    right = declaration.group(1)
    if _SOURCE.search(right):
        return set(params)
    return {name for name in _QUOTED.findall(right) if name in params}


__all__ = ["DomRedirectSinkCheck"]
