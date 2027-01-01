"""Per-check health: hits, recency, cost spent.

The blind spot this closes: with 8,383 registered checks and 45 proven end to end, a
rule that never fires is indistinguishable from a rule with nothing to report. The
per-scan metrics already existed, but nothing kept them across runs, so "this rule has
not hit since March" could not be asked.

This module folds saved reports into one row per check
(check_id, runs, requests, seconds, hits, hit_rate, last_hit_at) and answers the two
questions that follow: which checks have ever produced a finding, and which have spent
requests without one - the possibly-dead list, sorted by what they cost.

It is read-only: a view over reports that already exist, and no state of its own.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib
from dataclasses import dataclass, replace, replace
from typing import Iterable, Sequence


@dataclass(frozen=True, slots=True)
class CheckHealth:
    """One check's track record across runs."""

    check_id: str
    runs: int = 0
    requests: int = 0
    seconds: float = 0.0
    hits: int = 0
    last_hit_at: str | None = None
    name: str = ""
    #: how the check has to be invoked to be able to fire at all: "default",
    #: "aggressive" or "timing". A silent aggressive rule is not a dead rule.
    mode: str = "default"

    @property
    def hit_rate(self) -> float:
        return (self.hits / self.runs) if self.runs else 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "check": self.check_id,
            "name": self.name,
            "runs": self.runs,
            "requests": self.requests,
            "seconds": round(self.seconds, 3),
            "hits": self.hits,
            "hit_rate": round(self.hit_rate, 4),
            "last_hit_at": self.last_hit_at,
            "mode": self.mode,
        }


@dataclass(frozen=True, slots=True)
class HealthReport:
    """Every check seen across the reports, plus the rollup numbers."""

    rows: tuple[CheckHealth, ...]
    scans: int = 0

    @property
    def observed(self) -> int:
        return len(self.rows)

    @property
    def live(self) -> int:
        return sum(1 for row in self.rows if row.hits)

    @property
    def silent(self) -> int:
        return self.observed - self.live

    def as_dict(self, *, days: int = 30) -> dict[str, object]:
        return {
            "scans": self.scans,
            "observed": self.observed,
            "live": self.live,
            "silent": self.silent,
            "stale": len(stale(self.rows, days)),
            "checks": [row.as_dict() for row in self.rows],
        }


def summarise(result: object) -> tuple[CheckHealth, ...]:
    """Fold one scan result into per-check health rows.

    A check that ran but produced nothing still gets a row: silence is the signal
    this module exists to make visible.
    """
    metrics = getattr(result, "metrics", None) or {}
    findings = getattr(result, "findings", None) or []
    per_check: dict[str, int] = {}
    names: dict[str, str] = {}
    for finding in findings:
        check_id = getattr(finding, "check_id", "")
        if not check_id:
            continue
        per_check[check_id] = per_check.get(check_id, 0) + 1
        title = getattr(finding, "title", "")
        if title:
            names.setdefault(check_id, str(title))

    at = str(getattr(result, "finished_at", "") or "") or None
    rows: list[CheckHealth] = []
    for check_id, value in metrics.items():
        if not isinstance(value, dict):
            continue
        hits = int(per_check.get(check_id, 0) or value.get("findings", 0) or 0)
        rows.append(CheckHealth(
            check_id=check_id,
            runs=int(value.get("runs", 0) or 0),
            requests=int(value.get("requests", 0) or 0),
            seconds=float(value.get("seconds", 0.0) or 0.0),
            hits=hits,
            last_hit_at=at if hits else None,
            name=names.get(check_id, ""),
        ))
    return tuple(_with_modes(rows))


def _with_modes(rows) -> list["CheckHealth"]:
    """Tag each row with how the check must be invoked to be able to fire.

    A rule behind --aggressive or --timing that has never hit is not dead: it has
    simply never been run in a mode that could hit. Without this column the stale
    list reads as "broken" and the real dead rules hide among them.
    """
    try:
        from lowhunt.registry import discover

        metas = {meta.id: meta for meta in discover()}
    except Exception:  # pragma: no cover - registry unavailable is not fatal here
        return list(rows)
    tagged = []
    for row in rows:
        meta = metas.get(row.check_id)
        mode = "default"
        if meta is not None:
            if getattr(meta, "aggressive", False):
                mode = "aggressive"
            elif row.check_id == "LH-SQL-002":
                mode = "timing"
        tagged.append(replace(row, mode=mode))
    return tagged


def fold(results: Iterable[object]) -> HealthReport:
    """Accumulate many scan results into one health report."""
    totals: dict[str, CheckHealth] = {}
    scans = 0
    for result in results:
        scans += 1
        for row in summarise(result):
            known = totals.get(row.check_id)
            if known is None:
                totals[row.check_id] = row
                continue
            newest = max(filter(None, (known.last_hit_at, row.last_hit_at)), default=None)
            totals[row.check_id] = replace(
                known,
                runs=known.runs + row.runs,
                requests=known.requests + row.requests,
                seconds=known.seconds + row.seconds,
                hits=known.hits + row.hits,
                last_hit_at=newest,
                name=known.name or row.name,
            )
    rows = tuple(sorted(totals.values(), key=lambda item: item.check_id))
    return HealthReport(rows=_with_names(rows), scans=scans)


def _with_names(rows: tuple[CheckHealth, ...]) -> tuple[CheckHealth, ...]:
    """Fill in names from the registry when a report did not carry one.

    A silent check never appears in a findings list, so the report holds no name for
    it - which left exactly the rows this module highlights unlabelled.
    """
    if all(row.name for row in rows):
        return rows
    try:
        from lowhunt.registry import discover

        known = {meta.id: meta.name for meta in discover()}
    except Exception:  # noqa: BLE001 - a missing registry must not break reporting
        return rows
    return tuple(replace(row, name=row.name or known.get(row.check_id, ""))
                 for row in rows)


def stale(
    rows: Sequence[CheckHealth],
    days: int = 30,
    *,
    now: str | None = None,
) -> tuple[CheckHealth, ...]:
    """Rows without a hit in the last N days - the possibly-dead list.

    Sorted by requests spent, then by id: the rule that burned the most traffic
    without a result is the first one worth reviewing. A check that never hit counts
    as infinitely stale.
    """
    if now:
        cutoff = dt.datetime.fromisoformat(now.replace("Z", "+00:00"))
    else:
        cutoff = dt.datetime.now(dt.timezone.utc)
    limit = cutoff - dt.timedelta(days=max(0, int(days)))

    out: list[CheckHealth] = []
    for row in rows:
        if not row.hits or not row.last_hit_at:
            out.append(row)
            continue
        try:
            seen = dt.datetime.fromisoformat(row.last_hit_at.replace("Z", "+00:00"))
        except ValueError:
            out.append(row)
            continue
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=dt.timezone.utc)
        if seen < limit:
            out.append(row)
    out.sort(key=lambda item: (-item.requests, item.check_id))
    return tuple(out)


class _Finding:
    """The two fields summarise() needs, rebuilt from a saved report."""

    __slots__ = ("check_id", "title")

    def __init__(self, check_id: str, title: str) -> None:
        self.check_id = check_id
        self.title = title


class _Loaded:
    """A saved report reduced to what fold() reads."""

    __slots__ = ("metrics", "findings", "finished_at")

    def __init__(self, metrics: dict, findings: tuple, finished_at: str | None) -> None:
        self.metrics = metrics
        self.findings = findings
        self.finished_at = finished_at


def _loaded(item: dict) -> _Loaded:
    findings = []
    for row in item.get("findings") or ():
        if isinstance(row, dict) and row.get("check"):
            findings.append(_Finding(str(row["check"]), str(row.get("title") or "")))
    return _Loaded(metrics=item.get("metrics") or {},
                   findings=tuple(findings),
                   finished_at=str(item.get("finished_at") or "") or None)


def load(paths: Sequence[str | pathlib.Path]) -> HealthReport:
    """Read saved JSON reports and fold them.

    A directory is searched recursively; anything that is not a lowhunt report (no
    metrics map) is skipped rather than guessed at.
    """
    files: list[pathlib.Path] = []
    for entry in paths:
        path = pathlib.Path(entry)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.json")))
        elif path.exists():
            files.append(path)
    results: list[object] = []
    for file in files:
        try:
            payload = json.loads(file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for item in payload if isinstance(payload, list) else [payload]:
            if isinstance(item, dict) and isinstance(item.get("metrics"), dict):
                results.append(_loaded(item))
    return fold(results)


def render(health: HealthReport, *, days: int = 30, limit: int = 20) -> str:
    """Rollup line plus the costliest silent rules."""
    lines = [
        "rule health · %d scan(s) · %d check(s) observed · %d ever hit · %d never hit"
        % (health.scans, health.observed, health.live, health.silent),
        "",
    ]
    quiet = stale(health.rows, days)
    if not quiet:
        lines.append("no silent checks - every rule that ran has hit at least once")
        return "\n".join(lines)
    lines.append("costliest silent checks (requests spent, no finding):")
    lines.append("%-14s %7s %7s %8s  %-10s %s"
                 % ("check", "runs", "reqs", "secs", "mode", "name"))
    for row in quiet[:limit]:
        #: the mode column is the difference between "dead" and "never run in a
        #: mode that could hit this rule" - without it the list always reads dead
        lines.append("%-14s %7d %7d %8.2f  %-10s %s"
                     % (row.check_id, row.runs, row.requests, row.seconds,
                        row.mode, row.name[:40]))
    if len(quiet) > limit:
        lines.append("... %d more" % (len(quiet) - limit))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: rulehealth [reports ...] [--days N] [--json]."""
    parser = argparse.ArgumentParser(
        prog="lowhunt rulehealth",
        description="derive per-check hit history from saved reports",
    )
    parser.add_argument("reports", nargs="*", default=["reports"],
                        help="report files or directories (default: reports)")
    parser.add_argument("--days", type=int, default=30,
                        help="a check is stale after this many days without a hit")
    parser.add_argument("--limit", type=int, default=20, help="rows to print")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    namespace = parser.parse_args(argv)

    health = load(namespace.reports)
    if not health.scans:
        print("rule health: no lowhunt reports found in " + ", ".join(namespace.reports))
        return 1
    if namespace.json:
        print(json.dumps(health.as_dict(days=namespace.days), indent=2))
    else:
        print(render(health, days=namespace.days, limit=namespace.limit))
    return 0


__all__ = ["CheckHealth", "HealthReport", "fold", "load", "main", "render", "stale",
           "summarise"]


if __name__ == "__main__":
    raise SystemExit(main())