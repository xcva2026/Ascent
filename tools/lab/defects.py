"""A defect is data: id, family, path, and the check that must find it.

The point of separating this from the handler is the expectation. While the expected
check id lives in a dict next to the code that serves the defect, a typo silently
turns a real miss into an untested row. Here every expectation is validated against
the registry, so a lab entry cannot point at a check that does not exist.

Roadmap: the serving layer lands in fixtures/; this module stays data-only.
Depends on: nothing at import time (the registry is injected by the caller).
Blocks: per-family recall, and the 45 -> 110 milestone.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence

PLANNED = "planned"
SEEDED = "seeded"
#: fixture exists and the origin really misbehaves, but the check does not
#: reproduce in a full scan. Counted as neither proof nor a hole in the lab - a
#: named product gap with a live repro attached.
DEMOTED = "demoted"


@dataclass(frozen=True, slots=True)
class Defect:
    """One planted weakness, described so a runner can check the outcome.

    expects is the whole point: the lab reports recall per id, so a defect no
    registered check could ever find is a bug in the lab, not a product miss.
    """

    id: str
    family: str
    path: str
    expects: tuple[str, ...]
    summary: str
    #: planned = declared only; seeded = served by the lab today
    milestone: str = PLANNED

    def __post_init__(self) -> None:
        if not self.id.startswith("LAB-"):
            raise ValueError("defect id must start with LAB-: " + self.id)
        if not self.path.startswith("/"):
            raise ValueError(self.id + ": path must start with /, got " + self.path)
        if not self.expects:
            raise ValueError(self.id + ": a defect with no expected check tests nothing")
        if self.milestone not in (PLANNED, SEEDED, DEMOTED):
            raise ValueError(self.id + ": unknown milestone " + self.milestone)

    @property
    def family_code(self) -> str:
        return self.id.split("-")[1]


def unknown_expectations(
    defects: Iterable[Defect], known_check_ids: Sequence[str] | set[str]
) -> list[str]:
    """Every expectation that names a check the registry does not have.

    Returned rather than raised so the caller (a test, or a strict runner) decides
    whether that is fatal.
    """
    known = set(known_check_ids)
    missing: list[str] = []
    for defect in defects:
        for check_id in defect.expects:
            if check_id not in known:
                missing.append(defect.id + " -> " + check_id)
    return missing


def duplicate_ids(defects: Iterable[Defect]) -> list[str]:
    """Ids declared twice - the failure mode a copy-pasted row always brings."""
    seen: set[str] = set()
    dupes: list[str] = []
    for defect in defects:
        if defect.id in seen:
            dupes.append(defect.id)
        seen.add(defect.id)
    return dupes


__all__ = ["DEMOTED", "Defect", "PLANNED", "SEEDED", "duplicate_ids", "unknown_expectations"]
