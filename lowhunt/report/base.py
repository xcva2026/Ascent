"""Reporter contract: one interface, N renderers, zero engine coupling.

``render`` is pure - it takes a :class:`~lowhunt.models.ScanResult` and returns a
string. Writing is a separate step (:meth:`Reporter.write`), which keeps every
renderer unit-testable without touching the filesystem and makes it trivial to
pipe a report into a chat message or a PR comment.
"""

from __future__ import annotations

import abc
import os

from lowhunt.errors import ReportError
from lowhunt.models import ScanResult


class Reporter(abc.ABC):
    name: str = "base"
    extension: str = "txt"
    produces_file: bool = True

    def __init__(self, *, include_evidence: bool = True) -> None:
        #: Cleared by --no-evidence. A renderer that embeds request or response
        #: excerpts and ignores this flag turns the CLI option into a lie, so
        #: every renderer that can show evidence has to consult it.
        self.include_evidence = include_evidence

    @abc.abstractmethod
    def render(self, result: ScanResult) -> str:
        """Pure function: result in, document out."""

    def write(self, result: ScanResult, directory: str, stem: str) -> str:
        path = os.path.join(directory, f"{stem}.{self.extension}")
        # Render first, then write to a temporary name and rename: a report that
        # is half written - process killed, disk full - is worse than no report,
        # because the consumer parses it happily and gets partial data.
        body = self.render(result)
        temporary = path + ".tmp"
        try:
            os.makedirs(directory, exist_ok=True)
            with open(temporary, "w", encoding="utf-8", newline="") as fh:
                fh.write(body)
            os.replace(temporary, path)
        except OSError as exc:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise ReportError(f"could not write {path}: {exc}") from exc
        return path


__all__ = ["Reporter"]
