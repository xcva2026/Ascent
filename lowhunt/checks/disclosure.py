"""Information disclosure: stack traces, debug modes, path leakage, comments.

The signal-to-noise rule for this module: report what an attacker can *use*.
An email address in the footer is not a finding; a Werkzeug debugger console,
a Django `DEBUG = True` traceback, or a `C:\\inetpub\\wwwroot` path is.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import excerpt_around

# --------------------------------------------------------------------------- #
# Error / stack-trace disclosure
# --------------------------------------------------------------------------- #

_TRACE_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "python",
        re.compile(r"Traceback \(most recent call last\):"),
        "A Python traceback was returned to the client.",
    ),
    (
        "django",
        re.compile(r"You're seeing this error because you have <code>DEBUG = True</code>", re.I),
        "Django DEBUG=True debug page is exposed.",
    ),
    (
        "flask-werkzeug",
        re.compile(r"(Werkzeug Debugger|werkzeug\.debug|Interactive Console)", re.I),
        "The Werkzeug interactive debugger is reachable.",
    ),
    (
        "php",
        re.compile(r"(Fatal error</b>:|Parse error</b>:|Uncaught \w+Error|Whoops, looks like)", re.I),
        "PHP error output (message plus file path) was returned.",
    ),
    (
        "java",
        re.compile(r"(java\.lang\.\w+Exception|at (com|org|javax)\.\w+\.[\w$.]+\([\w.]+\.java:\d+\))"),
        "A Java stack trace with class names and line numbers was returned.",
    ),
    (
        "dotnet",
        re.compile(r"(System\.\w+Exception:|Microsoft\.Data\.SqlClient|at System\.Web\.)", re.I),
        "A .NET exception trace was returned.",
    ),
    (
        "node",
        re.compile(r"(at Object\.<anonymous> \(/[\w./-]+\.js:\d+:\d+\)|node_modules/[\w@./-]+:\d+)"),
        "A Node.js stack trace with filesystem paths was returned.",
    ),
    (
        "ruby",
        re.compile(r"(\.rb:\d+:in `\w+'|ActionController::RoutingError)", re.I),
        "A Ruby/Rails stack trace was returned.",
    ),
    (
        "sql",
        re.compile(
            r"(SQLSTATE\[\w+\]|You have an error in your SQL syntax|"
            r"ORA-\d{4,5}|PostgreSQL.{0,40}ERROR|unclosed quotation mark)",
            re.I,
        ),
        "A database error message leaked, which also hints at an injectable sink.",
    ),
)

_DEBUG_ENDPOINTS = re.compile(
    r"(/__debug__/|/_profiler/|/actuator/(env|heapdump|configprops)|"
    r"/jolokia/|/solr/admin/info/system|/h2-console|/console/login)",
    re.I,
)


@register
class StackTraceCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-001",
        name="Verbose error or stack trace disclosed",
        severity=Severity.MEDIUM,
        summary=(
            "The application returned an internal stack trace, framework debug page, "
            "or raw database error to an unauthenticated client. This hands an "
            "attacker exact framework versions, absolute file paths, internal class "
            "names, and often the query that failed - a direct head start on "
            "exploitation, and in the ORM case proof of an injectable sink."
        ),
        remediation=(
            "Return a generic error page to clients and log the detail server-side. "
            "In Django set `DEBUG = False`; in Flask set `PROPAGATE_EXCEPTIONS = False` "
            "and never ship the Werkzeug debugger; in PHP set `display_errors = Off` "
            "and `log_errors = On`."
        ),
        cwe=("CWE-209", "CWE-200"),
        owasp=("A05:2021", "A04:2021"),
        tags=("disclosure", "error-handling"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_text or snap.status < 400:
            # most stacks come back with 4xx/5xx, but some frameworks answer 200;
            # only skip if the body is clearly binary
            if snap.error or not snap.is_text:
                return []
        body = subject.text[:400_000]
        if not body:
            return []
        out: list[Finding] = []
        for name, pattern, description in _TRACE_PATTERNS:
            match = pattern.search(body)
            if not match:
                continue
            snippet = excerpt_around(body, match.group(0), 160)
            out.append(self.finding(
                url=subject.url,
                summary=description,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=match.group(0),
                    matched=(match.group(0),),
                    note=f"Excerpt:\n{snippet}",
                ),
                slot=f"trace:{name}",
                title=f"{name} stack trace / debug output disclosed",
                confidence=Confidence.CONFIRMED,
            ))
        return out


@register
class DebugConsoleCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-002",
        name="Management or debug console exposed",
        severity=Severity.MEDIUM,
        summary=(
            "The response body or links reference a framework management console "
            "(Werkzeug, Django Debug Toolbar, Spring Actuator, H2 console, Jolokia). "
            "These interfaces expose configuration, environment variables and in "
            "several cases arbitrary code execution once reached."
        ),
        remediation=(
            "Never expose management endpoints on the public listener. Bind them to "
            "localhost or a separate admin port, and require authentication even "
            "there."
        ),
        cwe=("CWE-200", "CWE-1188"),
        owasp=("A05:2021",),
        tags=("disclosure", "misconfig"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_text:
            return []
        body = subject.text[:400_000]
        hits = sorted({m.group(1).lower() for m in _DEBUG_ENDPOINTS.finditer(body)})
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="References to debug/management endpoints: " + ", ".join(hits[:5]) + ".",
            evidence=Evidence(
                request=snap.request.render(),
                matched=tuple(hits[:10]),
            ),
            slot="debug-endpoint-ref",
            confidence=Confidence.TENTATIVE,
        )]


# --------------------------------------------------------------------------- #
# Path / internal addressing leakage
# --------------------------------------------------------------------------- #

_PATH_PATTERNS = (
    re.compile(r"(?<![\w/])(/var/www/[\w./-]+)"),
    re.compile(r"(?<![\w/])(/home/[\w.-]+/[\w./-]+)"),
    re.compile(r"(?<![\w/])(/srv/[\w./-]+)"),
    re.compile(r"([A-Za-z]:\\\\?(?:inetpub|Users|wwwroot|xampp)\\\\[\w.\\ -]+)"),
    re.compile(r"(/opt/(?:tomcat|app|services)/[\w./-]+)"),
)
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|127\.0)\."
    r"\d{1,3}\.\d{1,3}\b"
)


@register
class PathDisclosureCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-003",
        name="Internal filesystem path or private address disclosed",
        severity=Severity.LOW,
        summary=(
            "The response contains an absolute server path or an RFC1918 address. "
            "Together they map the internal network and the deployment layout, which "
            "is exactly the reconnaissance an attacker would otherwise have to earn."
        ),
        remediation=(
            "Strip paths and internal addresses from every client-facing payload. "
            "Emit relative paths only, and translate backend errors before they leave "
            "the service boundary."
        ),
        cwe=("CWE-200",),
        owasp=("A05:2021",),
        tags=("disclosure",),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_text:
            return []
        body = subject.text[:400_000]
        if not body:
            return []
        matches: list[str] = []
        for pattern in _PATH_PATTERNS:
            matches.extend(m.group(1) for m in pattern.finditer(body))
        matches.extend(m.group(0) for m in _PRIVATE_IP.finditer(body))
        matches = list(dict.fromkeys(matches))[:12]
        if not matches:
            return []
        return [self.finding(
            url=subject.url,
            summary=f"{len(matches)} internal path/address value(s) present in the response.",
            evidence=Evidence(
                request=snap.request.render(),
                matched=tuple(matches),
                note="First occurrences only; the full body may contain more.",
            ),
            slot="path-disclosure",
            confidence=Confidence.FIRM,
        )]


# --------------------------------------------------------------------------- #
# Comment leakage
# --------------------------------------------------------------------------- #

_SENSITIVE_COMMENT = re.compile(
    r"(password|passwd|pwd|secret|api[_-]?key|apikey|token|credential|"
    r"private[_-]?key|BEGIN [A-Z ]*PRIVATE KEY|aws_|AKIA[0-9A-Z]{16}|"
    r"todo|fixme|hack|xxx|do not (?:ship|deploy|commit)|"
    r"internal\s+(?:only|use|note|api|admin|endpoint|host|staging)|"
    r"staging\s+(?:admin|host|server|url)|"
    r"remove\s+(?:before|prior)|before\s+(?:launch|deploy|release)|"
    r"temp(?:orary)?\s+(?:password|key|credential))",
    re.I,
)
_TOKEN_LITERAL = re.compile(
    r"\b(?:"
    r"AKIA[0-9A-Z]{16}"
    r"|ghp_[A-Za-z0-9]{30,}"
    r"|sk-[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r")\b"
)


@register
class CommentDisclosureCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-004",
        name="Sensitive data in HTML/JS comments",
        severity=Severity.LOW,
        summary=(
            "A comment in the served HTML or inline script mentions credentials, "
            "keys, internal hosts, or a known-weak path. Comments ship to the client "
            "and survive long after the developer believes the note is private."
        ),
        remediation=(
            "Strip comments in the production build. Treat anything in an HTML or JS "
            "comment as public, and rotate any key that was ever committed in one."
        ),
        cwe=("CWE-615", "CWE-200"),
        owasp=("A05:2021",),
        tags=("disclosure", "comments"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not snap.is_html:
            return []
        candidates: list[str] = list(subject.comments)
        # also catch single-line // comments in inline script
        for blob in subject.inline_js:
            for line in blob.splitlines():
                if "//" in line:
                    candidates.append(line.split("//", 1)[1])
        out: list[Finding] = []
        hit_comments: list[str] = []
        hit_tokens: list[str] = []
        for comment in candidates:
            if len(comment) < 6 or len(comment) > 600:
                continue
            if _TOKEN_LITERAL.search(comment):
                hit_tokens.extend(m.group(0) for m in _TOKEN_LITERAL.finditer(comment))
                hit_comments.append(comment.strip())
            elif _SENSITIVE_COMMENT.search(comment):
                hit_comments.append(comment.strip())
        if not hit_comments:
            return []
        if hit_tokens:
            out.append(self.finding(
                url=subject.url,
                summary=f"A hard-coded credential literal appears in a comment ({hit_tokens[0][:8]}…).",
                severity=Severity.MEDIUM,
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    matched=tuple(dict.fromkeys(hit_tokens)),
                    note="Token-shaped literals found in served comments or inline script.",
                ),
                slot="comment-token",
                title="Credential literal exposed in page source",
            ))
        out.append(self.finding(
            url=subject.url,
            summary=f"{len(hit_comments)} comment(s) mention sensitive keywords.",
            evidence=Evidence(
                matched=tuple(dict.fromkeys(hit_comments))[:8],
                note="Comments were extracted from the served document.",
            ),
            slot="comment-keywords",
            confidence=Confidence.TENTATIVE,
        ))
        return out


# --------------------------------------------------------------------------- #
# Source-code leakage
# --------------------------------------------------------------------------- #

_SOURCE_MARKERS = (
    ("<?php", "PHP source"),
    ("<?=", "PHP short echo tag"),
    ("#!/usr/bin/env python", "Python shebang"),
    ("#!/bin/bash", "shell shebang"),
    ("require_once(", "PHP include"),
    ("from django.", "Django import"),
    ("import React", "React import"),
    ("namespace App\\", "PHP namespace"),
)


@register
class SourceLeakCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-INF-005",
        name="Server-side source code served as text",
        severity=Severity.MEDIUM,
        summary=(
            "The response body looks like unexecuted server-side source rather than "
            "its output. A misconfigured handler is serving the file verbatim, which "
            "usually means database credentials sit one directory away."
        ),
        remediation=(
            "Ensure the handler executes the file before it is served, deny requests "
            "for source extensions at the web server, and move configuration out of "
            "the document root."
        ),
        cwe=("CWE-540", "CWE-200"),
        owasp=("A05:2021",),
        tags=("disclosure", "misconfig"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or snap.status != 200:
            return []
        if not snap.is_text or snap.content_type in ("text/html", "application/xhtml+xml"):
            return []
        head = snap.text(4000).lstrip()
        hits = [label for marker, label in _SOURCE_MARKERS if marker in head]
        if not hits:
            return []
        return [self.finding(
            url=subject.url,
            summary="Response begins with server-side source markers: " + ", ".join(hits) + ".",
            evidence=Evidence(
                request=snap.request.render(),
                response=head[:500],
                matched=tuple(hits),
            ),
            slot="source-leak",
            confidence=Confidence.CONFIRMED,
        )]
