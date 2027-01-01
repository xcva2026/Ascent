"""Resumable scans (B3).

A 700-check sweep against a slow host takes minutes, and every interruption -
a closed laptop, a Ctrl-C, a container restart - used to mean starting over.
The expensive half of a scan is the target lane: each check is one to sixty
requests, and their results do not depend on each other.

So the state file records only what is safe to skip: the ids that finished
without an exception. A check that failed is retried next time, because "it
raised" is not "it was answered". Nothing about the findings is stored - those
live in the report - which keeps the state file small and disposable.
"""

from __future__ import annotations

import datetime
import json
import os
import pathlib
import tempfile

from lowhunt.utils import LOG

VERSION = 1


def key_for(host: str, port: int) -> str:
    """Stable file name for one target: host and port, nothing else.

    The path is not part of the key on purpose: scoping a scan to /admin and
    then to / should not throw away the work already done on the same host.
    """
    safe = "".join(ch if ch.isalnum() or ch in "-._" else "_" for ch in host)
    return f"{safe}-{port}.json"


class ScanState:
    """Which checks already completed for one target."""

    __slots__ = ("path", "completed", "_dirty")

    def __init__(self, path: pathlib.Path, completed: set[str] | None = None) -> None:
        self.path = path
        self.completed: set[str] = set(completed or ())
        self._dirty = False

    # -- loading ---------------------------------------------------------- #
    @classmethod
    def load(cls, directory: str | pathlib.Path, key: str) -> "ScanState":
        path = pathlib.Path(directory) / key
        if not path.exists():
            return cls(path)
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            # A truncated state file is a stale cache, not a reason to refuse to
            # scan: start clean and say so once.
            LOG.warning("ignoring unreadable scan state %s: %s", path, exc)
            return cls(path)
        if not isinstance(payload, dict) or payload.get("version") != VERSION:
            LOG.debug("scan state %s has an unknown version; starting fresh", path)
            return cls(path)
        completed = payload.get("completed") or []
        return cls(path, {str(item) for item in completed if isinstance(item, str)})

    # -- queries ---------------------------------------------------------- #
    def is_done(self, check_id: str) -> bool:
        return check_id in self.completed

    def __len__(self) -> int:
        return len(self.completed)

    def summary(self) -> dict[str, object]:
        return {"completed": len(self.completed), "file": str(self.path)}

    # -- mutation --------------------------------------------------------- #
    def mark(self, check_id: str) -> None:
        if check_id not in self.completed:
            self.completed.add(check_id)
            self._dirty = True

    def save(self, force: bool = False) -> bool:
        """Write atomically; returns True when something was actually written."""
        if not self._dirty and not force:
            return False
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": VERSION,
            "updated": dt_now(),
            "completed": sorted(self.completed),
        }
        handle, temporary = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                json.dump(payload, stream, ensure_ascii=False)
            os.replace(temporary, self.path)      # atomic on both NTFS and POSIX
        except OSError as exc:
            LOG.warning("could not write scan state %s: %s", self.path, exc)
            try:
                os.unlink(temporary)
            except OSError:
                pass
            return False
        self._dirty = False
        return True


def dt_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


__all__ = ["ScanState", "key_for", "VERSION"]
