"""One consistent stranger per target.

A scan that changes User-Agent on every request is not stealthy; it is a signal. Real
clients keep one identity for a session, so this module does the same: the profile is
chosen from a hash of the host, which makes it **stable inside a target and different
across targets** without any state to keep.

The profiles are plausible browser signatures, not a claim about evading detection. If
a site wants to block scanners it will; rotating three header values will not stop it,
and pretending otherwise would make the report dishonest about what was tried.
"""

from __future__ import annotations

import hashlib
from typing import Any

__all__ = ["PROFILES", "headers_for", "profile_for"]

#: Each profile is internally consistent: the UA, the Client Hints and the platform
#: agree with each other. A Chrome UA with a Firefox Sec-CH-UA is worse than no rotation.
PROFILES: tuple[dict[str, str], ...] = (
    {
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"),
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-CH-UA": '"Chromium";v="126", "Not:A-Brand";v="24"',
        "Sec-CH-UA-Platform": '"Windows"',
        "Sec-CH-UA-Mobile": "?0",
    },
    {
        "User-Agent": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                       "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 "
                       "Safari/605.1.15"),
        "Accept-Language": "en-GB,en;q=0.9",
    },
    {
        "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 "
                       "Firefox/127.0"),
        "Accept-Language": "en-US,en;q=0.5",
    },
    {
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                       "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0"),
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Sec-CH-UA": '"Microsoft Edge";v="125", "Chromium";v="125"',
        "Sec-CH-UA-Platform": '"Windows"',
        "Sec-CH-UA-Mobile": "?0",
    },
)


def profile_for(host: str) -> dict[str, str]:
    """Deterministic choice: same host always gets the same profile.

    Two independent indices - one for the user agent, one for the language - so the
    number of distinct identities is len(PROFILES) squared rather than len(PROFILES).
    With one index, a quarter of all host pairs looked identical, which defeats the
    point of rotating at all.
    """
    key = (host or "").strip().lower()
    digest = hashlib.sha256(key.encode("utf-8")).digest()
    chosen = dict(PROFILES[digest[0] % len(PROFILES)])
    language_source = PROFILES[digest[1] % len(PROFILES)]
    chosen["Accept-Language"] = language_source["Accept-Language"]
    return chosen


def headers_for(host: str, base: dict[str, Any] | None = None) -> dict[str, str]:
    """Base headers with the identity merged in. Caller keys win."""
    merged = {str(k): str(v) for k, v in (base or {}).items()}
    for name, value in profile_for(host).items():
        merged.setdefault(name, value)
    return merged
