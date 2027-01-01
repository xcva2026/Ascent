"""C6: the close-out command must be narrow and runnable.

It re-runs exactly one check against one origin. Two things matter: it never
widens the scope back to a full site sweep, and it works for a finding whose URL
carries a path, a query or a port.
"""

from __future__ import annotations

from lowhunt import notes
from lowhunt.models import Finding, Severity


def _finding(url: str, check_id: str = "LH-FIL-001") -> Finding:
    return Finding(check_id=check_id, title="t", severity=Severity.LOW,
                   url=url, summary="s")


def test_hint_is_reduced_to_the_origin():
    hint = notes.hint_for(_finding("https://example.com:8443/app/.env?x=1"))
    assert hint.startswith("python -m lowhunt scan -u https://example.com:8443 ")
    assert ".env" not in hint
    assert "--check LH-FIL-001" in hint


def test_hint_asks_for_every_severity():
    """A fix that only lowers the severity still counts as progress."""
    assert "--min-severity info" in notes.hint_for(_finding("https://a.test/x"))


def test_executable_can_be_overridden():
    hint = notes.hint_for(_finding("https://a.test/x"), executable="lowhunt")
    assert hint.startswith("lowhunt scan -u https://a.test ")


def test_url_without_scheme_falls_back_to_the_url():
    assert "not-a-url" in notes.hint_for(_finding("not-a-url"))
