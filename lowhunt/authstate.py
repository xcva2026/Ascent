"""Auth-state comparison (A1): does a page answer the same without a session?

A catalogue row only proves a page is reachable. Reachable is not the same as
unprotected: a login wall also answers 200 with the product's markers in it. The
only cheap way to tell the two apart is to ask twice - once with the session,
once without - and compare.

Why the thresholds are shaped the way they are:

* a 401/403/3xx to the anonymous request is proof of a gate, not of a leak;
* two 200s are only interesting when the bodies match, so similarity decides;
* similarity below 0.6 means the anonymous request got a different document -
  a login page, an error page, an empty shell. All three are "not a leak", and
  saying "protected" there is the conservative answer: we would rather miss a
  panel than call a login form exposed.
* the 0.6-0.95 band is genuinely ambiguous (i18n, ads, nonce) and stays unknown.

This module does not decide severity; it reports a verdict and the numbers it
used, and the caller decides what to do with them.
"""

from __future__ import annotations

from dataclasses import dataclass

from lowhunt.checks.base import CheckContext
from lowhunt.bodydiff import compare as structural
from lowhunt.inject import baseline_text, ratio

#: Bodies at or above this similarity are treated as the same page.
SAME_PAGE = 0.95
#: Below this similarity the anonymous response is clearly a different document.
DIFFERENT_PAGE = 0.60

UNPROTECTED = "unprotected"
PROTECTED = "protected"
UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Comparison:
    """What the two responses said, and what that is worth."""

    url: str
    authenticated_status: int
    anonymous_status: int
    similarity: float
    verdict: str

    @property
    def unprotected(self) -> bool:
        return self.verdict == UNPROTECTED


async def compare(
    ctx: CheckContext,
    url: str,
    *,
    same_page: float = SAME_PAGE,
    different_page: float = DIFFERENT_PAGE,
) -> Comparison:
    """Fetch a URL with and without the session and classify the pair."""
    authenticated = await ctx.get(url, cache=False)
    anonymous = await ctx.get(url, cache=False, anonymous=True)
    if authenticated is None or anonymous is None:
        return Comparison(url, 0, 0, 0.0, UNKNOWN)
    if authenticated.error or anonymous.error:
        return Comparison(url, authenticated.status, anonymous.status, 0.0, UNKNOWN)

    anonymous_status = anonymous.status
    if anonymous_status in (401, 403) or 300 <= anonymous_status < 400:
        # A gate answered. Whatever the body says, the session was required.
        return Comparison(url, authenticated.status, anonymous_status, 0.0, PROTECTED)
    if anonymous_status != 200 or authenticated.status != 200:
        return Comparison(url, authenticated.status, anonymous_status, 0.0, UNKNOWN)

    left = baseline_text(authenticated)
    right = baseline_text(anonymous)
    if not left or not right:
        return Comparison(url, authenticated.status, anonymous_status, 0.0, UNKNOWN)

    # A page that only differs by a per-request nonce used to land in the middle
    # band and be reported UNKNOWN; a UNKNOWN page is a bug left unreported.
    if structural(left, right).same:
        return Comparison(url, authenticated.status, anonymous_status, 1.0, UNPROTECTED)

    similarity = ratio(left, right)
    if similarity >= same_page:
        return Comparison(url, authenticated.status, anonymous_status, similarity, UNPROTECTED)
    if similarity < different_page:
        return Comparison(url, authenticated.status, anonymous_status, similarity, PROTECTED)
    # The middle band is where i18n, ad slots and per-request nonces live. Saying
    # anything confident here is how a scanner earns its false positives.
    return Comparison(url, authenticated.status, anonymous_status, similarity, UNKNOWN)


__all__ = ["Comparison", "compare", "DIFFERENT_PAGE", "PROTECTED",
           "SAME_PAGE", "UNKNOWN", "UNPROTECTED"]
