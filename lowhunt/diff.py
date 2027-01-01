"""Compare two scans by structural fingerprint.



``Finding.fingerprint`` was designed for exactly this: it excludes the title and

the query string, so a reworded check or a shifted id does not look like a new

bug. That makes the diff trustworthy enough to gate a deploy on.



    lowhunt diff baseline.json current.json

    lowhunt diff baseline.json current.json --fail-on-new medium



Three buckets, and the naming matters: *new* means "appeared since the

baseline", *resolved* means "was there, is gone", *persisting* means "unchanged".

A finding that merely moved between URLs shows up as new + resolved, which is

the honest answer - we do not attempt to track renamed locations.

"""



from __future__ import annotations



import json

from dataclasses import dataclass, field

from typing import Any



from lowhunt.models import Severity



_SEVERITY_RANK = {s.name.lower(): int(s) for s in Severity}





@dataclass(slots=True)

class ScanDiff:

    baseline_path: str = ""

    current_path: str = ""

    baseline_target: str = ""

    current_target: str = ""

    new: list[dict[str, Any]] = field(default_factory=list)

    resolved: list[dict[str, Any]] = field(default_factory=list)

    persisting: list[dict[str, Any]] = field(default_factory=list)



    # -- aggregation ------------------------------------------------------- #



    @property

    def changed(self) -> bool:

        return bool(self.new or self.resolved)



    def counts(self) -> dict[str, int]:

        return {

            "new": len(self.new),

            "resolved": len(self.resolved),

            "persisting": len(self.persisting),

        }



    def worst_new(self) -> str:

        if not self.new:

            return "none"

        ranks = [(_SEVERITY_RANK.get(str(f.get("severity", "info")), 0)) for f in self.new]

        return Severity(max(ranks)).name.lower()



    def exceeds(self, threshold: Severity) -> bool:

        floor = int(threshold)

        return any(

            _SEVERITY_RANK.get(str(f.get("severity", "info")), 0) >= floor

            for f in self.new

        )



    def as_dict(self) -> dict[str, Any]:

        return {

            "tool": "lowhunt-diff",

            "baseline": {

                "path": self.baseline_path,

                "target": self.baseline_target,

            },

            "current": {

                "path": self.current_path,

                "target": self.current_target,

            },

            "counts": self.counts(),

            "worst_new_severity": self.worst_new(),

            "new": self.new,

            "resolved": self.resolved,

            "persisting": self.persisting,

        }



    def to_json(self) -> str:

        return json.dumps(self.as_dict(), indent=2, ensure_ascii=False)



    # -- rendering --------------------------------------------------------- #



    def render_console(self) -> str:

        lines: list[str] = []

        counts = self.counts()

        lines.append("")

        lines.append("lowhunt diff")

        lines.append(f"  baseline  {self.baseline_target or '(unknown)'}  "

                     f"[{self.baseline_path}]")

        lines.append(f"  current   {self.current_target or '(unknown)'}  "

                     f"[{self.current_path}]")

        lines.append(f"  new={counts['new']}  resolved={counts['resolved']}  "

                     f"persisting={counts['persisting']}")

        if not self.changed:

            lines.append("")

            lines.append("  no change")

            lines.append("")

            return "\n".join(lines)



        for title, bucket in (("NEW", self.new), ("RESOLVED", self.resolved)):

            if not bucket:

                continue

            lines.append("")

            lines.append(f"  {title}")

            for finding in bucket[:40]:

                severity = str(finding.get("severity", "")).upper()

                check = finding.get("check", "")

                url = finding.get("url", "")

                lines.append(f"    [{severity:<6}] {check:<12} {url}")

            if len(bucket) > 40:

                lines.append(f"    … and {len(bucket) - 40} more")

        lines.append("")

        return "\n".join(lines)



    def render_markdown(self) -> str:

        counts = self.counts()

        lines = [

            "# lowhunt diff",

            "",

            f"- **Baseline**: `{self.baseline_target}` ({self.baseline_path})",

            f"- **Current**: `{self.current_target}` ({self.current_path})",

            f"- **New**: {counts['new']} · **Resolved**: {counts['resolved']} · "

            f"**Persisting**: {counts['persisting']}",

            "",

        ]

        if not self.changed:

            lines.append("**No change** between the two scans.")

            return "\n".join(lines)



        for title, bucket in (("New findings", self.new), ("Resolved findings", self.resolved)):

            if not bucket:

                continue

            lines.extend([f"## {title}", "", "| Severity | Check | URL | Summary |",

                          "|---|---|---|---|"])

            for finding in bucket:

                lines.append(

                    f"| {finding.get('severity', '')} "

                    f"| `{finding.get('check', '')}` "

                    f"| `{finding.get('url', '')}` "

                    f"| {str(finding.get('summary', '')).replace('|', chr(92) + '|')} |"

                )

            lines.append("")

        return "\n".join(lines)





# --------------------------------------------------------------------------- #

# Loading and diffing

# --------------------------------------------------------------------------- #





def load_scan(path: str) -> dict[str, Any]:

    with open(path, "r", encoding="utf-8") as fh:

        payload = json.load(fh)

    if not isinstance(payload, dict) or "findings" not in payload:

        raise ValueError(f"{path} is not a lowhunt JSON report")

    return payload





def diff_scans(

    baseline: dict[str, Any],

    current: dict[str, Any],

    *,

    baseline_path: str = "",

    current_path: str = "",

) -> ScanDiff:

    old = {str(f.get("id")): f for f in baseline.get("findings", []) if f.get("id")}

    new = {str(f.get("id")): f for f in current.get("findings", []) if f.get("id")}



    return ScanDiff(

        baseline_path=baseline_path,

        current_path=current_path,

        baseline_target=str((baseline.get("target") or {}).get("url", "")),

        current_target=str((current.get("target") or {}).get("url", "")),

        new=[new[k] for k in new if k not in old],

        resolved=[old[k] for k in old if k not in new],

        persisting=[new[k] for k in new if k in old],

    )





def diff_files(baseline_path: str, current_path: str) -> ScanDiff:

    return diff_scans(

        load_scan(baseline_path),

        load_scan(current_path),

        baseline_path=baseline_path,

        current_path=current_path,

    )





__all__ = ["ScanDiff", "diff_files", "diff_scans", "load_scan"]

