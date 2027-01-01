"""What to run after the fix (C6).

A finding without a verification step leaves the reader with "I think I fixed
it". The cheapest honest close-out is the command that re-runs exactly this
check against exactly this target - narrow, fast, and it either goes quiet or it
does not.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from lowhunt.models import Finding


def hint_for(finding: Finding, *, executable: str = "python -m lowhunt") -> str:
    """A single command that re-runs this check against this origin."""
    parts = urlsplit(finding.url)
    origin = f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else finding.url
    return (
        f"{executable} scan -u {origin} --check {finding.check_id} "
        "--min-severity info --profile full"
    )


__all__ = ["hint_for"]
