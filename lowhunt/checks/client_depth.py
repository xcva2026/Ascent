"""Client-side depth: browser-facing defects the markup itself proves.

No browser is needed for these: the HTML and inline script already contain the
decision. Each check is a conservative pattern over a specific construct, with a
pure helper so the exact boundary between a hit and a miss can be unit-tested
without a server.

These are the classes that show up in modern SPAs and that a header-only scanner
never sees: reverse tabnabbing, wildcard postMessage targets, DOM clobbering,
``data:`` and ``javascript:`` URIs, and ``document.domain`` relaxation.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_ANCHOR = re.compile(r"<a\b[^>]*>", re.I | re.S)
_ATTR_TARGET = re.compile(r"\btarget\s*=\s*(?:\"(_blank)\"|'(_blank)'|(_blank)(?=[\s>]))", re.I)
_ATTR_REL = re.compile(r"\brel\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I)
_POSTMESSAGE = re.compile(r"\.postMessage\s*\([^)]*,\s*[\"']\*[\"']", re.I | re.S)
_NAMED_ELEMENT = re.compile(
    r"<(form|input|iframe|object|embed|img|a|button|textarea|select)\b([^>]*)>", re.I | re.S)
_ATTR_NAME = re.compile(r"\b(?:id|name)\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s>]+))", re.I)
_DATA_URI = re.compile(
    r"<(?:a|iframe|object|embed|link|form|area|base)\b[^>]*\b(?:href|src|action|data)\s*="
    r"\s*(?:\"|\')?\s*data\s*:\s*text/html", re.I | re.S)
_DOMAIN_WRITE = re.compile(r"\bdocument\s*\.\s*domain\s*=", re.I)
_JS_URI = re.compile(
    r"<(?:a|area|form|button)\b[^>]*\b(?:href|action|formaction)\s*="
    r"\s*(?:\"|\')?\s*javascript\s*:", re.I | re.S)


def _attr(tag: str, name: str) -> str:
    match = re.search(r"\b" + name + r"\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
                      tag, re.I)
    if not match:
        return ""
    return next((group for group in match.groups() if group is not None), "")


def tabnabbing_links(html: str) -> list[str]:
    """Anchors that open a new tab without an opener-severing rel token."""
    out: list[str] = []
    for match in _ANCHOR.finditer(html):
        tag = match.group(0)
        if not _ATTR_TARGET.search(tag):
            continue
        rel = _attr(tag, "rel").lower().split()
        if "noopener" in rel or "noreferrer" in rel:
            continue
        out.append(" ".join(tag.split())[:160])
    return out


def wildcard_postmessage(scripts: Iterable[str]) -> list[str]:
    """postMessage calls whose targetOrigin is the wildcard."""
    out: list[str] = []
    for script in scripts:
        for match in _POSTMESSAGE.finditer(script):
            out.append(" ".join(script[max(0, match.start() - 40):match.end() + 20].split())[:200])
    return out


def clobbering_pairs(html: str, scripts: Iterable[str]) -> list[str]:
    """(element name, script use) where a named element can shadow a global."""
    names: set[str] = set()
    for match in _NAMED_ELEMENT.finditer(html):
        for attr in _ATTR_NAME.finditer(match.group(2)):
            value = next((group for group in attr.groups() if group is not None), "")
            value = value.strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]{2,}", value):
                names.add(value)
    if not names:
        return []
    out: list[str] = []
    for script in scripts:
        declared = set(re.findall(r"\b(?:var|let|const|function|class)\s+([A-Za-z_$][\w$]*)",
                                  script))
        for name in sorted(names - declared):
            use = re.compile(r"(?:\bwindow\s*\.\s*" + re.escape(name) + r"\b"
                             + r"|(?<![.\w$])" + re.escape(name) + r"\s*\.)")
            found = use.search(script)
            if found:
                out.append(" ".join(script[max(0, found.start() - 30):found.end() + 40].split())
                           [:200] + " <-> " + name)
    return out


def data_uri_refs(html: str) -> list[str]:
    return [" ".join(match.group(0).split())[:200] for match in _DATA_URI.finditer(html)]


def document_domain_writes(scripts: Iterable[str]) -> list[str]:
    out: list[str] = []
    for script in scripts:
        for match in _DOMAIN_WRITE.finditer(script):
            out.append(" ".join(script[max(0, match.start() - 30):match.end() + 60].split())[:200])
    return out


def javascript_uris(html: str) -> list[str]:
    return [" ".join(match.group(0).split())[:200] for match in _JS_URI.finditer(html)]


_PROTO_SOURCE = re.compile(r"URLSearchParams|location\.(?:search|hash)|document\.referrer",
                           re.I)
_PROTO_SINK = re.compile(r"Object\.assign\s*\(|\$\.extend\s*\(|\$\.parseJSON\s*\(|"
                         r"_\.merge\s*\(|deepMerge\s*\(", re.I)
_PROTO_WINDOW = 240


def prototype_pollution(scripts: Iterable[str]) -> list[str]:
    """A merge sink fed by a URL source - the shape that enables __proto__ pollution."""
    out: list[str] = []
    for script in scripts:
        for sink in _PROTO_SINK.finditer(script):
            start = max(0, sink.start() - _PROTO_WINDOW // 2)
            window = script[start:sink.start()] + script[sink.end():sink.end() + _PROTO_WINDOW]
            if _PROTO_SOURCE.search(window):
                out.append(" ".join(script[start:sink.end() + 80].split())[:220])
                break
    return out


_WINDOW_OPEN = re.compile(r"window\.open\s*\(\s*([^,)]+)", re.I)
_OPEN_SOURCE = re.compile(r"location\.|document\.URL|document\.referrer|URLSearchParams", re.I)


def window_open_from_location(scripts: Iterable[str]) -> list[str]:
    out: list[str] = []
    for script in scripts:
        for match in _WINDOW_OPEN.finditer(script):
            # The source is often one statement earlier (`var next = location.hash;
            # window.open(next)`), so look at a short window, not just the argument.
            start = max(0, match.start() - 160)
            window = script[start:match.end() + 80]
            if _OPEN_SOURCE.search(window):
                out.append(" ".join(script[match.start():match.end() + 60].split())[:200])
    return out


def _snippet(subject: Observation) -> str:
    return subject.snapshot.text(400_000) if not subject.snapshot.error else ""


@register
class TabnabbingCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-001", name="Reverse tabnabbing on external link", severity=Severity.LOW,
        summary=("A link uses target=_blank without rel=noopener or noreferrer. The opened "
                 "page gets a handle to window.opener and can redirect the original tab to a "
                 "phishing page while the user believes they never left the site."),
        remediation=("Add rel=\"noopener noreferrer\" to every target=_blank link, or open "
                     "external links with the noopener attribute."),
        cwe=("CWE-1022",), owasp=("A01:2021",), tags=("client-side", "link"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = tabnabbing_links(_snippet(subject))[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A _blank link opens without rel=noopener/noreferrer.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(),
                              matched=tuple(hits)),
            slot="tabnabbing",
        )]


@register
class WildcardPostMessageCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-002", name="postMessage sent with wildcard targetOrigin",
        severity=Severity.MEDIUM,
        summary=("A script calls postMessage with '*' as targetOrigin. Any frame on the page "
                 "can receive the payload, including a frame injected by a third-party script "
                 "or an attacker-controlled widget."),
        remediation=("Pass the exact expected origin of the receiving frame as targetOrigin, "
                     "and validate event.origin in the receiving handler."),
        cwe=("CWE-669", "CWE-942"), owasp=("A01:2021",), tags=("client-side", "postmessage"),
        cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = wildcard_postmessage(subject.inline_js or ())[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A postMessage call targets '*' instead of a fixed origin.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(),
                              matched=tuple(hits)),
            slot="postmessage-wildcard",
        )]


@register
class DomClobberingCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-003", name="DOM clobbering surface", severity=Severity.MEDIUM,
        summary=("An element with an attacker-influenceable id/name can shadow a global that "
                 "an inline script reads through window.<name> or <name>.property. When user "
                 "content can inject markup, this turns a HTML-injection bug into script "
                 "control without executing a script tag."),
        remediation=("Declare locals explicitly, avoid implicit globals on window, use "
                     "Document.all/OwnProperty checks before trusting a global, and sanitise "
                     "user-controlled HTML so id/name attributes cannot be injected."),
        cwe=("CWE-471",), owasp=("A03:2021",), tags=("client-side", "dom"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = clobbering_pairs(_snippet(subject), subject.inline_js or ())[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A named element shares a name with a global read by inline script.",
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(request=subject.snapshot.request.render(),
                              matched=tuple(hits),
                              note="Confirm the element's id/name can be influenced by input."),
            slot="dom-clobbering",
        )]


@register
class DataUriCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-004", name="data:text/html URI in link or frame", severity=Severity.MEDIUM,
        summary=("A link, frame or form points at a data:text/html URI. These inherit the "
                 "origin of the embedding page, so a single injected href becomes script "
                 "execution in the application's own origin rather than a sandbox."),
        remediation=("Reject data: URIs wherever a URL is rendered, and use a strict "
                     "scheme allowlist (http/https, relative paths) for href/src/action."),
        cwe=("CWE-79", "CWE-601"), owasp=("A03:2021",), tags=("client-side", "uri"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = data_uri_refs(_snippet(subject))[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A data:text/html URI is used as a link or frame target.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(), matched=tuple(hits)),
            slot="data-uri",
        )]


@register
class DocumentDomainCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-005", name="document.domain relaxed", severity=Severity.MEDIUM,
        summary=("A script assigns to document.domain, which lowers the same-origin boundary "
                 "to a registrable parent domain. Any sibling subdomain - including one that "
                 "is compromised or user-controlled - can then read this page's DOM."),
        remediation=("Remove document.domain assignments and use postMessage with explicit "
                     "origin checks or Cross-Origin Resource Sharing instead."),
        cwe=("CWE-942",), owasp=("A01:2021",), tags=("client-side", "origin"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = document_domain_writes(subject.inline_js or ())[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="Inline script assigns to document.domain.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(), matched=tuple(hits)),
            slot="document-domain",
        )]


@register
class PrototypePollutionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-PROTO-002", name="Prototype pollution sink fed by URL input",
        severity=Severity.MEDIUM,
        summary=("Inline script merges URL-derived data into an object with a generic "
                 "merge function. A parameter named `__proto__` or `constructor.prototype` "
                 "can then add properties to every object in the page, which frequently "
                 "turns into script execution or an authentication bypass."),
        remediation=("Merge with an explicit key allowlist, reject `__proto__`, `constructor` "
                     "and `prototype` keys, and use `Object.create(null)` or a Map for "
                     "dictionary data."),
        cwe=("CWE-1321",), owasp=("A03:2021",), tags=("client-side", "dom", "prototype"),
        cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = prototype_pollution(subject.inline_js or ())[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A merge function is fed by a URL source without key filtering.",
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(request=subject.snapshot.request.render(),
                              matched=tuple(hits),
                              note="Confirm the merged keys reach a prototype-pollution sink."),
            slot="prototype-pollution",
        )]


@register
class WindowOpenFromLocationCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-007", name="window.open target built from the URL",
        severity=Severity.LOW,
        summary=("Inline script passes location-derived text to window.open. An attacker "
                 "who can append a query or fragment controls the tab that opens, which "
                 "is a DOM open redirect and a phishing primitive."),
        remediation=("Resolve the destination against a fixed allowlist of paths and "
                     "reject absolute URLs, `javascript:` and `data:` schemes."),
        cwe=("CWE-601",), owasp=("A01:2021",), tags=("client-side", "dom", "redirect"),
        cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = window_open_from_location(subject.inline_js or ())[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="window.open receives a location-derived target.",
            confidence=Confidence.TENTATIVE,
            evidence=Evidence(request=subject.snapshot.request.render(),
                              matched=tuple(hits)),
            slot="window-open-location",
        )]


@register
class JavascriptUriCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CLT-006", name="javascript: URI in href or form action", severity=Severity.LOW,
        summary=("A link or form action uses a javascript: URI. If any part of the URI can be "
                 "influenced by input, clicking it executes script in the page's origin."),
        remediation=("Remove javascript: URIs from rendered links and form actions; route "
                     "actions through event handlers or real endpoints."),
        cwe=("CWE-79",), owasp=("A03:2021",), tags=("client-side", "uri"), cost=0,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        hits = javascript_uris(_snippet(subject))[:3]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="A javascript: URI appears in a link or form action.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=subject.snapshot.request.render(), matched=tuple(hits)),
            slot="javascript-uri",
        )]
