"""Terminal progress counter for sequential scans.

Intentionally minimal: a live progress bar during a 1.5-second scan is noise, so
this prints one line every few pages and a total at the end. It is only used
when targets are scanned one at a time - under target-level concurrency the
output would interleave, so the batch path prints per-target summaries instead.
"""

from __future__ import annotations


class Progress:
    def __init__(self, label: str) -> None:
        self.label = label
        self.pages = 0
        self._console = None

    def start(self) -> None:
        try:
            from rich.console import Console
            self._console = Console(stderr=True)
        except ImportError:  # pragma: no cover
            self._console = None

    def update(self, index: int, url: str, status: int) -> None:
        self.pages = index
        if self._console is not None and index % 5 == 1:
            self._console.print(
                f"[dim]{self.label}[/] page {index} · {status} · {url[:90]}",
                highlight=False,
            )

    def stop(self) -> None:
        if self._console is not None and self.pages:
            self._console.print(
                f"[dim]{self.label}: {self.pages} page(s)[/]", highlight=False
            )


__all__ = ["Progress"]
