"""Exception taxonomy.

Before this module every failure was `Exception`: a DNS timeout, a broken report
path and a cancelled job all looked the same to the caller, so "retry" and
"abort" were guesses. Four classes are enough to make the decision explicit:

* TransportError  - the network failed; retrying may help
* LoginError      - authentication replay failed; checks continue anonymously
* ReportError     - writing a report failed; the findings are still valid
* ConfigError     - the user asked for something impossible; abort before scanning

`lowhunt` still runs on Python 3.10, so these are plain classes rather than a
sealed hierarchy with match statements - the taxonomy is for callers, not syntax.
"""

from __future__ import annotations


class LowhuntError(Exception):
    """Base class so a caller can catch everything from this tool at once."""


class TransportError(LowhuntError):
    """A request could not be completed.

    Carries the coordinates a caller needs in order to log the failure without
    re-deriving them, plus whether another attempt could plausibly help. The
    transport raises this at the single-attempt boundary and catches it at the
    retry boundary, so the taxonomy is load-bearing instead of decorative:
    before this, "why did it fail" was a two-element tuple nobody could extend.
    """

    def __init__(
        self, method: str, url: str, reason: str, *, retryable: bool = False
    ) -> None:
        self.method = method
        self.url = url
        self.reason = reason
        self.retryable = retryable
        super().__init__("%s %s: %s" % (method, url, reason))


class LoginError(LowhuntError):
    """The configured login replay did not produce a session."""


class ReportError(LowhuntError):
    """A report could not be written (disk, permissions, encoding)."""


class ConfigError(LowhuntError):
    """The configuration is contradictory or incomplete."""


__all__ = [
    "ConfigError",
    "LoginError",
    "LowhuntError",
    "ReportError",
    "TransportError",
]
