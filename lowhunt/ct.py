"""Subdomains from certificate transparency, with no API key and no account.

crt.sh publishes every certificate it has seen, and it answers a plain GET. That makes
this the one OSINT source that works on a machine with nothing installed - which is why
it is worth having even though the paid APIs give more.

Two rules keep the output honest:

* only names that belong to the requested domain are returned; a certificate covers
  many names and most of them are somebody else's;
* wildcards are reported as the wildcard they are (*.example.com), never silently
  expanded into guesses about which hostnames exist.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable
from urllib.parse import quote
from urllib.request import Request, urlopen

__all__ = ["DEFAULT_URL", "parse", "query", "normalise"]

#: The public endpoint. {domain} is replaced with the percent-encoded domain;
#: the literal %25 is the encoded percent sign crt.sh expects, not a format slot.
DEFAULT_URL = "https://crt.sh/?q=%25.{domain}&output=json"

_LABEL = re.compile(r"^[a-z0-9_*]([a-z0-9*_-]*[a-z0-9_])?$", re.I)


def normalise(name: str, domain: str) -> str:
    """Lowercase, drop a leading wildcard dot, and keep only in-domain names."""
    text = (name or "").strip().lower().rstrip(".")
    if not text:
        return ""
    text = text.lstrip("*").lstrip(".")
    root = domain.lower().rstrip(".")
    if not root:
        return ""
    if text != root and not text.endswith("." + root):
        return ""
    labels = text.split(".")
    if any(not _LABEL.match(label) for label in labels):
        return ""
    return text


def parse(rows: Iterable[dict[str, Any]] | str, domain: str) -> list[str]:
    """Every distinct in-domain name in a crt.sh answer, wildcards included."""
    if isinstance(rows, str):
        try:
            rows = json.loads(rows)
        except ValueError:
            return []
    found: set[str] = set()
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        for key in ("name_value", "common_name"):
            for piece in str(row.get(key) or "").splitlines():
                name = normalise(piece, domain)
                if name:
                    found.add(name)
    return sorted(found)


def query(domain: str, *, timeout: float = 20.0, url: str = DEFAULT_URL) -> list[str]:
    """Ask crt.sh. Returns [] when it cannot answer, never raises."""
    target = url.replace("{domain}", quote(domain.strip().lower(), safe=""))
    request = Request(target, headers={"User-Agent": "lowhunt-ct/1"})
    try:
        with urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - an unreachable source is not a finding
        return []
    return parse(body, domain)
