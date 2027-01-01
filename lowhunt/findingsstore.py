"""A findings store that can spill to disk (roadmap B7).

Ten thousand findings in a list is fine; a hundred thousand is a leak. The store
keeps whatever it is given reachable, but when a path is set every finding is
also written as one JSON object per line, so the report stage can stream instead
of holding the whole scan in memory.

Append-only and flushed per record on purpose: a scan that crashes halfway leaves
a readable prefix, which is exactly what you want to look at after a crash.
"""

from __future__ import annotations

import json
import pathlib


class FindingsStore:
    """Count, iterate, and optionally mirror every finding to a JSONL file."""

    def __init__(self, path=None, *, echo=None) -> None:
        self.path = pathlib.Path(path) if path else None
        self._items: list = []
        self._handle = None
        self._written = 0
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._handle = self.path.open("w", encoding="utf-8")

    def add(self, finding) -> None:
        self._items.append(finding)
        if self._handle is not None:
            payload = finding.as_dict() if hasattr(finding, "as_dict") else dict(finding)
            self._handle.write(json.dumps(payload, ensure_ascii=False) + chr(10))
            self._handle.flush()
            self._written += 1

    def extend(self, findings) -> None:
        for finding in findings:
            self.add(finding)

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self):
        return iter(self._items)

    @property
    def spilled(self) -> int:
        return self._written

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def open_store(path=None) -> FindingsStore:
    return FindingsStore(path)


__all__ = ["FindingsStore", "open_store"]
