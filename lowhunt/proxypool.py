"""Several proxies, and a rule for when to stop trusting one.

Rotating per request is the wrong default for a scanner: cookies, CSRF tokens and
session ids die the moment the exit address changes, so a scan that rotates mid-session
silently turns into a scan of a logged-out stranger. The pool therefore rotates **per
target**, not per request, and a proxy that fails is benched for a cooldown instead of
being deleted - a proxy that is down for ten seconds is not a proxy that is gone.

Nothing here decides whether a proxy is honest. It only remembers what happened.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

__all__ = ["Proxy", "ProxyPool", "parse_proxies"]

#: Schemes we can actually route through httpx.
SCHEMES = ("http://", "https://", "socks5://", "socks5h://")


def parse_proxies(spec: str) -> list[str]:
    """Read "a,b,c" or a file with one proxy per line. Comments and blanks dropped."""
    text = (spec or "").strip()
    if not text:
        return []
    entries: list[str] = []
    path = Path(text)
    if "\n" not in text and "," not in text and path.is_file():
        entries = path.read_text(encoding="utf-8", errors="replace").splitlines()
    else:
        entries = text.replace("\n", ",").split(",")
    cleaned: list[str] = []
    for entry in entries:
        item = entry.strip()
        if not item or item.startswith("#"):
            continue
        if "://" not in item:
            item = "http://" + item
        if not item.lower().startswith(SCHEMES):
            continue
        # A proxy without a port is a typo, not a proxy: "nope" must not become one.
        bare = item.split("://", 1)[1]
        host, _, port = bare.rpartition(":")
        if not host or not port.isdigit() or not 0 < int(port) < 65536:
            continue
        if item not in cleaned:
            cleaned.append(item)
    return cleaned


@dataclass
class Proxy:
    url: str
    ok: int = 0
    failed: int = 0
    benched_until: float = 0.0
    last_error: str = ""

    def usable(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) >= self.benched_until

    def as_dict(self) -> dict:
        return {"url": self.url, "ok": self.ok, "failed": self.failed,
                "benched": not self.usable(), "last_error": self.last_error}


@dataclass
class ProxyPool:
    """Round-robin over healthy entries, with a cooldown after a failure."""

    urls: list[str] = field(default_factory=list)
    cooldown: float = 300.0
    _cursor: int = 0

    def __post_init__(self) -> None:
        self._entries = [Proxy(url=url) for url in dict.fromkeys(self.urls or [])]

    def __len__(self) -> int:
        return len(self._entries)

    def entries(self) -> list[Proxy]:
        return list(self._entries)

    def pick(self) -> str | None:
        """The next usable proxy, or None when every entry is benched."""
        now = time.time()
        for _ in range(len(self._entries)):
            entry = self._entries[self._cursor % len(self._entries)]
            self._cursor += 1
            if entry.usable(now):
                return entry.url
        return None

    def report(self, url: str, ok: bool, error: str = "") -> None:
        """Record how a proxy behaved. A failure benches it, it does not remove it."""
        for entry in self._entries:
            if entry.url != url:
                continue
            if ok:
                entry.ok += 1
                entry.benched_until = 0.0
            else:
                entry.failed += 1
                entry.last_error = error[:200]
                entry.benched_until = time.time() + max(0.0, self.cooldown)
            return

    def healthy(self) -> int:
        now = time.time()
        return sum(1 for entry in self._entries if entry.usable(now))


def from_config(spec: str, cooldown: float = 300.0) -> ProxyPool | None:
    """Build a pool from config, or None when no proxies were configured."""
    urls = parse_proxies(spec)
    return ProxyPool(urls=urls, cooldown=cooldown) if urls else None
