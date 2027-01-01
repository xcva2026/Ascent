"""Upload verification: prove a file landed, then remove it (A7).

An accept attribute is a claim; a file that comes back with your marker in it is
a fact. The rule that uses this module runs only under --aggressive, because
writing to somebody else's server is a mutation - and it must delete what it
wrote, which is why the cleanup result is part of the verdict rather than a log
line nobody reads.
"""

from __future__ import annotations

import re

#: never a path, never an executable extension: the probe must not be a payload
BASE = "lowhunt-%s"
MARKER = "lowhunt-upload-%s"
#: the only suffixes a probe may use - an allowlist, because a denylist of
#: executable extensions is always one extension behind.
SAFE_SUFFIXES = (".txt", ".log", ".dat")


def probe_name(token: str, suffix: str = ".txt") -> str:
    """A collision-free, non-executable name derived from the scan token."""
    clean = re.sub(r"[^a-z0-9]+", "", (token or "probe").lower())[:16] or "probe"
    safe = suffix if (suffix or "").lower() in SAFE_SUFFIXES else ".txt"
    return (BASE % clean) + safe


def marker(token: str) -> str:
    clean = re.sub(r"[^a-z0-9]+", "", (token or "probe").lower())[:16] or "probe"
    return MARKER % clean


def verdict(fetched_body: str, token: str, deleted: bool):
    """(proven, why) - the file came back with our marker, and cleanup reported."""
    tag = marker(token)
    if tag not in (fetched_body or ""):
        return False, "the uploaded file did not come back with the marker"
    if not deleted:
        return True, ("upload accepted and readable without authentication; the probe "
                      "file could NOT be removed - clean it up by hand")
    return True, "upload accepted and readable without authentication; probe file removed"


__all__ = ["MARKER", "NAME", "marker", "probe_name", "verdict"]
