"""Structural comparison of two response bodies.

Character similarity answers the wrong question. Two answers to a boolean-blind
SQL payload differ by one word - "0 results" against "1 result" - and a character
ratio calls them 0.999 similar, so the injection looks absent. Meanwhile every
response carries a fresh nonce, so a page that is otherwise identical scores 0.98
and the baseline no longer matches itself.

What a differential test actually needs is a decision, not a number:

* same         - nothing changed once per-request noise is removed;
* substantive  - a change survived noise removal, so the input did something.

Noise is the set of values a server regenerates on every response: hashes, UUIDs,
epoch stamps, ISO timestamps, nonce-ish long hex. They are replaced by a filler
before comparison, so a nonce-only difference collapses to equality.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher

__all__ = ["Delta", "compare", "same", "scrub", "substantive"]

#: Lines compared per body. Beyond this the tail is summarised, not diffed:
#: a 20,000-line HTML dump tells you nothing new after the first screenful.
MAX_LINES = 2000

#: Values regenerated per response. Order matters only for readability.
NOISE = (
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
    re.compile(r"\b[0-9a-f]{16,}\b", re.I),
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s\"'<>]*", re.I),
    re.compile(r"\b1[5-9]\d{8}(?:\d{3})?\b"),
    re.compile(r"\bcsrf[_-]?token[\"']?\s*[:=]\s*[\"'][^\"']{8,}", re.I),
)

FILLER = "\u0000"


@dataclass(slots=True)
class Delta:
    """What changed between two bodies, after noise removal."""

    same: bool = True
    substantive: bool = False
    changed: int = 0
    noise: int = 0
    similarity: float = 1.0
    samples: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        return {
            "same": self.same,
            "substantive": self.substantive,
            "changed": self.changed,
            "noise": self.noise,
            "similarity": round(self.similarity, 4),
            "samples": list(self.samples),
        }


def scrub(line: str) -> str:
    """Replace every per-request value with a fixed filler."""
    out = line
    for pattern in NOISE:
        out = pattern.sub(FILLER, out)
    return out


def _lines(text: str) -> list[str]:
    """Meaningful lines: whitespace-collapsed, blank lines dropped."""
    out: list[str] = []
    for raw in str(text).splitlines():
        line = " ".join(raw.split())
        if line:
            out.append(line)
        if len(out) >= MAX_LINES:
            break
    return out


def _sample(text: str, width: int = 120) -> str:
    text = " ".join(str(text).split())
    return text[:width] + ("..." if len(text) > width else "")


def compare(baseline: str, candidate: str) -> Delta:
    """Line-level structural delta with per-request noise removed."""
    left, right = _lines(baseline), _lines(candidate)
    if not left and not right:
        return Delta(same=True, substantive=False, similarity=1.0)
    if not left or not right:
        return Delta(same=False, substantive=True, changed=1, similarity=0.0)

    cleaned_left = [scrub(line) for line in left]
    cleaned_right = [scrub(line) for line in right]
    matcher = SequenceMatcher(None, cleaned_left, cleaned_right, autojunk=False)
    changed = noise = 0
    samples: list[str] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            # Lines that only matched after scrubbing are noise by definition: the
            # server regenerated a value and nothing else moved.
            noise += sum(1 for a, b in zip(left[i1:i2], right[j1:j2]) if a != b)
            continue
        pairs = list(zip(cleaned_left[i1:i2], cleaned_right[j1:j2]))
        if pairs and all(a == b for a, b in pairs):
            noise += max(1, i2 - i1)
            continue
        changed += max(1, max(i2 - i1, j2 - j1))
        for line in (cleaned_right[j1:j2] or cleaned_left[i1:i2])[:2]:
            if len(samples) < 3:
                samples.append(_sample(line))
    total = max(len(left), len(right))
    similarity = 1.0 - (changed / total) if total else 1.0
    return Delta(same=changed == 0, substantive=changed > 0, changed=changed,
                 noise=noise, similarity=max(0.0, similarity),
                 samples=tuple(samples))


def same(baseline: str, candidate: str) -> bool:
    """True when the two bodies differ only in per-request noise."""
    return compare(baseline, candidate).same


def substantive(baseline: str, candidate: str) -> bool:
    """True when a change survived noise removal."""
    return compare(baseline, candidate).substantive
