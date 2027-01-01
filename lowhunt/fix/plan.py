"""Fix plans, never writes (F5).

The scanner reads a response and says "add the header". Turning that into an
edit of someone else tree is a different kind of promise: a wrong patch is a
broken build at best and a security regression at worst. So this module only
ever produces a plan - a unified diff plus the checks it is expected to silence -
and verification re-runs those checks to prove the patch did what it claims.

Nothing here writes to the repository. Applying a plan is the operator job, and
the diff makes that a deliberate act.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Hunk:
    """One proposed edit: replace old with new inside a file."""

    path: str
    old: str
    new: str
    note: str = ""

    def diff(self, context: int = 2) -> str:
        before = self.old.splitlines(keepends=True)
        after = self.new.splitlines(keepends=True)
        return "".join(difflib.unified_diff(before, after,
                                            fromfile=self.path, tofile=self.path,
                                            n=context))


@dataclass
class FixPlan:
    """A set of hunks plus the check ids they should silence."""

    target: str = ""
    hunks: list[Hunk] = field(default_factory=list)
    silences: tuple[str, ...] = ()

    def add(self, path: str, old: str, new: str, note: str = "") -> None:
        self.hunks.append(Hunk(path=path, old=old, new=new, note=note))

    def __len__(self) -> int:
        return len(self.hunks)

    def is_empty(self) -> bool:
        return not self.hunks

    def render(self) -> str:
        if not self.hunks:
            return ""
        parts = [hunk.diff() for hunk in self.hunks if hunk.diff()]
        return "\n".join(part for part in parts if part)

    def as_dict(self) -> dict[str, object]:
        return {
            "target": self.target,
            "silences": list(self.silences),
            "hunks": [
                {"path": h.path, "note": h.note, "diff": h.diff()}
                for h in self.hunks
            ],
        }


#: The plan for a finding that names a header: server configs are text files,
#: and the honest suggestion is a line to add, not a patch we guess at.
HEADER_HINTS = {
    "strict-transport-security": (
        "Strict-Transport-Security: max-age=31536000; includeSubDomains"
    ),
    "content-security-policy": (
        "Content-Security-Policy: default-src 'self'; object-src 'none'"
    ),
    "x-content-type-options": "X-Content-Type-Options: nosniff",
    "x-frame-options": "X-Frame-Options: DENY",
    "referrer-policy": "Referrer-Policy: strict-origin-when-cross-origin",
    "permissions-policy": (
        "Permissions-Policy: camera=(), microphone=(), geolocation=()"
    ),
}


def build(finding) -> FixPlan:
    """A plan for one finding. An empty plan means no mechanical fix is known."""
    plan = FixPlan(target=getattr(finding, "url", ""), silences=(finding.check_id,))
    meta = getattr(finding, "meta", {}) or {}
    header = str(meta.get("header") or "").strip().lower()
    hint = HEADER_HINTS.get(header)
    if hint:
        plan.add(
            path="<server configuration>",
            old="# no " + header + " configured",
            new=hint,
            note="add this header at the edge or in the application",
        )
    return plan


__all__ = ["FixPlan", "Hunk", "HEADER_HINTS", "build"]