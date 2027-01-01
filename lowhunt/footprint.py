"""How loud was this scan? Answer from the report, not from memory.

X10 (blue-team view) mostly needs logs we do not have. The one part that is measurable
here is the scan's own noise: how many requests bought how many pages, how dense the
rules were, and how fast it went. Those numbers are already in every report, and they
are the ones that decide whether a real site will rate-limit you or notice you.

Nothing here predicts detection. It reports arithmetic with a stated threshold, so an
operator can argue about the threshold instead of the verdict.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Footprint", "measure", "verdict"]

#: Requests per page above this is usually catalogue noise rather than coverage.
NOISY_REQUESTS_PER_PAGE = 30.0

#: Requests per second above this will trip most WAF rate limits.
FAST_REQUESTS_PER_SECOND = 20.0


@dataclass
class Footprint:
    requests: int = 0
    pages: int = 0
    checks_run: int = 0
    elapsed_s: float = 0.0
    findings: int = 0
    requests_per_page: float = 0.0
    checks_per_page: float = 0.0
    requests_per_second: float = 0.0
    #: Catalogue rows the gate refused to run, and how much of the planned work that
    #: was. Without this, "81 requests per page" cannot say where the noise came from.
    catalogue_skipped: int = 0
    catalogue_share: float = 0.0
    requests_per_check: float = 0.0
    #: The engine's own sentence about the gate. When it exists it wins: this module's
    #: arithmetic is a fallback for reports written before the engine said anything.
    gate_reason: str = ""
    missing: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {"requests": self.requests, "pages": self.pages,
                "checks_run": self.checks_run, "elapsed_s": self.elapsed_s,
                "findings": self.findings,
                "requests_per_page": round(self.requests_per_page, 1),
                "checks_per_page": round(self.checks_per_page, 1),
                "requests_per_second": round(self.requests_per_second, 2),
                "catalogue_skipped": self.catalogue_skipped,
                "catalogue_share": round(self.catalogue_share, 3),
                "requests_per_check": round(self.requests_per_check, 2),
                "gate_reason": self.gate_reason,
                "missing": list(self.missing)}


def measure(report: dict[str, Any]) -> Footprint:
    """Derive the noise figures. Absent fields are named, never guessed."""
    stats = report.get("stats") or {}
    result = Footprint(
        requests=int(stats.get("requests") or 0),
        pages=int(stats.get("pages") or 0),
        checks_run=int(stats.get("checks_run") or 0),
        elapsed_s=float(stats.get("elapsed_s") or 0.0),
        findings=len(report.get("findings") or []),
        catalogue_skipped=int(stats.get("skipped_catalogue") or 0),
        gate_reason=str(stats.get("catalogue_gate_reason") or ""),
    )
    if "skipped_catalogue" not in stats:
        result.missing.append("skipped_catalogue")
    considered = result.checks_run + result.catalogue_skipped
    if considered:
        result.catalogue_share = result.catalogue_skipped / float(considered)
    if result.checks_run:
        result.requests_per_check = result.requests / float(result.checks_run)
    if result.pages > 0:
        result.requests_per_page = result.requests / float(result.pages)
        result.checks_per_page = result.checks_run / float(result.pages)
    else:
        result.missing.append("pages")
    if result.elapsed_s > 0:
        result.requests_per_second = result.requests / result.elapsed_s
    else:
        result.missing.append("elapsed_s")
    if not result.requests:
        result.missing.append("requests")
    return result


def verdict(footprint: Footprint, *,
            page_threshold: float | None = None,
            rps_threshold: float | None = None) -> list[str]:
    """Plain sentences about the arithmetic. No claim about being noticed.

    Thresholds are arguments because "too loud" depends on the site: the console's
    defaults are a starting point, not a law.
    """
    page_limit = NOISY_REQUESTS_PER_PAGE if page_threshold is None else page_threshold
    rps_limit = FAST_REQUESTS_PER_SECOND if rps_threshold is None else rps_threshold
    out: list[str] = []
    noisy = footprint.requests_per_page > page_limit
    fast = footprint.requests_per_second > rps_limit
    if footprint.requests_per_page > page_limit:
        out.append("noisy: %.1f requests per page (threshold %.0f) - most of them are "
                   "catalogue rows, not coverage"
                   % (footprint.requests_per_page, page_limit))
    if footprint.requests_per_second > rps_limit:
        out.append("fast: %.1f requests per second (threshold %.0f) - most WAFs will "
                   "throttle this" % (footprint.requests_per_second, rps_limit))
    if footprint.gate_reason:
        # One fact, one source. The engine measured it; do not paraphrase it.
        out.append("gate: " + footprint.gate_reason)
    elif footprint.catalogue_skipped:
        out.append("gated: %d catalogue row(s) skipped (%.0f%% of all planned rules)"
                   % (footprint.catalogue_skipped, footprint.catalogue_share * 100))
    if footprint.requests_per_check:
        out.append("cost: %.2f request(s) per executed check"
                   % footprint.requests_per_check)
    if footprint.pages and footprint.findings:
        out.append("density: %d finding(s) from %d page(s)"
                   % (footprint.findings, footprint.pages))
    if not noisy and not fast:
        out.append("quiet: within both thresholds")
    return out


def from_file(path: str | pathlib.Path) -> Footprint:
    payload = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    return measure(payload)
