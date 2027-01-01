"""Automatic fixes (F5) - patches, never in-place edits.

Roadmap: F5  automatic remediation

Rule: a scanner that edits code is a liability. This package can build a
reviewable unified diff, can verify a fix by re-running the originating check,
and cannot write to the project being scanned. The patch is the deliverable.
"""

__all__: list[str] = []
