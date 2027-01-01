"""Wall-clock budget (B4).

The request budget stops a scan from hammering a host; nothing stopped it from
running until three in the morning. A deadline is the operator's answer to "I
have ten minutes": when it expires the scan stops starting new work, lets the
in-flight checks finish, and says what it skipped.

Design notes:

* zero or negative means "no deadline", so the default behaviour is unchanged;
* the deadline is consulted, never enforced by cancellation - killing a task
  mid-request loses the evidence it was about to record;
* expiry is one-way: a deadline that has passed does not un-pass.
"""

from __future__ import annotations

import time


class Deadline:
    """A point in time after which no new work may start."""

    __slots__ = ("_expires_at",)

    def __init__(self, seconds: float | None = None) -> None:
        self._expires_at: float | None = None
        if seconds is not None and seconds > 0:
            self._expires_at = time.monotonic() + float(seconds)

    @classmethod
    def none(cls) -> "Deadline":
        return cls(None)

    @property
    def set(self) -> bool:
        return self._expires_at is not None

    @property
    def expired(self) -> bool:
        return self._expires_at is not None and time.monotonic() >= self._expires_at

    @property
    def remaining(self) -> float | None:
        if self._expires_at is None:
            return None
        return max(0.0, self._expires_at - time.monotonic())

    def describe(self) -> str:
        if not self.set:
            return "no deadline"
        if self.expired:
            return "deadline reached"
        left = self.remaining or 0.0
        return f"{left:.1f}s left"


__all__ = ["Deadline"]
