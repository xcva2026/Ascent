"""JSON: the canonical machine-readable form.

Field names are stable; this is what CI diffs and what the fingerprint-based
regression check compares against.
"""

from __future__ import annotations

from lowhunt.models import ScanResult
from lowhunt.report.base import Reporter


class JsonReporter(Reporter):
    name = "json"
    extension = "json"

    def render(self, result: ScanResult) -> str:
        return result.to_json(include_evidence=self.include_evidence)


__all__ = ["JsonReporter"]
