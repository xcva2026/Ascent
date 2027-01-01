"""Turn a finding into the command that reproduces it.

Triage ends with "show me again" - and the fastest honest answer is the exact
request that produced the finding, not a description of it. The console already
offered this per row; the same text belongs in every report a reader might open.

Two rules, both from the write-probe era:

* only the method and the URL are emitted - no cookies, no tokens, no headers
  that could carry a session into a shell history;
* when the method is not GET the command carries a warning, because the finding
  came from a probe that wrote something.
"""

from __future__ import annotations

from lowhunt.models import Finding

WRITE_NOTE = "this finding came from a write probe; run it only against your own asset"


def _quote(url: str) -> str:
    """Shell-quote for curl: single quotes, with the embedded-quote dance."""
    return "'" + url.replace("'", "'\\''") + "'"


def method_of(request: str) -> str:
    """First word of the recorded request line, or GET when it is unreadable."""
    first = request.splitlines()[0] if request else ""
    parts = first.split()
    if len(parts) >= 2 and parts[0].isalpha():
        return parts[0].upper()
    return "GET"


def command_for(*, url: str, request: str = "") -> tuple[str, str]:
    """Return (curl command, warning note). Empty url yields an empty command."""
    if not url:
        return "", ""
    method = method_of(request)
    command = "curl -i"
    if method != "GET":
        command += " -X " + method
    command += " " + _quote(url)
    return command, (WRITE_NOTE if method != "GET" else "")


def for_finding(finding: Finding) -> tuple[str, str]:
    """Same thing, for a Finding object as the reporters hold it."""
    return command_for(url=finding.url, request=finding.evidence.request)


__all__ = ["command_for", "for_finding", "method_of", "WRITE_NOTE"]
