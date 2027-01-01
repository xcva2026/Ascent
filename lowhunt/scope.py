"""Scope enforcement.

A scanner that wanders outside the agreed host set is a liability, so every
outbound URL passes through :meth:`Scope.allows` before a socket is opened.
The rules are intentionally boring and explicit:

1. scheme must be http/https;
2. host must equal the target host, be a subdomain of it, or appear in
   ``extra_hosts`` (exact match);
3. host must share the registrable domain with the target unless it is listed;
4. any ``exclude_patterns`` regex match wins over everything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit

from lowhunt.models import Target
#: (site_key is no longer used here: scope never walks up to the parent domain)


@dataclass(slots=True)
class Scope:
    target: Target
    allow_subdomains: bool = True
    extra_hosts: frozenset[str] = frozenset()
    exclude: tuple[re.Pattern[str], ...] = ()

    # ------------------------------------------------------------------ #

    @classmethod
    def from_target(
        cls,
        target: Target,
        *,
        allow_subdomains: bool = True,
        extra_hosts: Iterable[str] = (),
        exclude_patterns: Iterable[str] = (),
    ) -> "Scope":
        patterns = tuple(
            re.compile(p) for p in exclude_patterns if p
        )
        return cls(
            target=target,
            allow_subdomains=allow_subdomains,
            extra_hosts=frozenset(h.strip().lower() for h in extra_hosts if h.strip()),
            exclude=patterns,
        )

    # ------------------------------------------------------------------ #

    def allows(self, url: str) -> bool:
        if not url:
            return False
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        if parts.scheme not in ("http", "https"):
            return False
        host = (parts.hostname or "").lower()
        if not host:
            return False
        if any(p.search(url) for p in self.exclude):
            return False
        return self.allows_host(host)

    def allows_host(self, host: str) -> bool:
        host = host.lower()
        if not host:
            return False
        if host in self.extra_hosts:
            return True
        base = self.target.host
        if host == base:
            return True
        if self.allow_subdomains and host.endswith("." + base):
            return True
        # Deliberately NOT "same registrable domain". A scan of scanme.nmap.org used
            # to wander onto nmap.org and file two findings against a site nobody asked
        # about; on a real run that is a false positive against a third party. Walking
        # *up* to the parent is never what an operator means. Use --extra-host when a
        # redirect really does land on the apex.
        return False

    def is_same_origin(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        return (
            (parts.hostname or "").lower() == self.target.host
            and parts.scheme == self.target.scheme
            and (parts.port or (443 if parts.scheme == "https" else 80))
            == self.target.port
        )

    def describe(self) -> str:
        bits = [f"host={self.target.host}", f"subdomains={self.allow_subdomains}"]
        if self.extra_hosts:
            bits.append("extra=" + ",".join(sorted(self.extra_hosts)))
        if self.exclude:
            bits.append(f"exclude={len(self.exclude)} pattern(s)")
        return " ".join(bits)


__all__ = ["Scope"]
