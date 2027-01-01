"""Which report fields are written, which are read, and which drifted apart.

A field can be written for months before anybody reads it (skipped_catalogue was), and a
template can read a key that the writer stopped producing. Both are silent: the first
wastes nothing, the second renders "None" in a report somebody may act on.

This module does the boring cross-check by reading the source, so the answer is a list
instead of an opinion. It is deliberately static: no scan is run, nothing is imported
from the scanner's hot path.
"""

from __future__ import annotations

import ast
import pathlib
import re
from dataclasses import dataclass, field

__all__ = ["Contract", "check", "produced_keys", "read_keys"]

ROOT = pathlib.Path(__file__).resolve().parent

#: Where report fields are consumed. Every module is scanned except the writer, so a
#: field is "unread" only when no file in the package mentions it at all.
CONSUMERS = ("**/*.py",)
#: models.py writes the keys; fields.py would match its own patterns.
EXCLUDE = ("models.py", "fields.py")

#: Files where a variable called "stats" is something else entirely. A static checker
#: cannot tell ScanStats from kb.stats(); naming the exception is more honest than a
#: cleverer regex that still gets it wrong.
NOT_SCAN_STATS = ("doctor.py",)

#: Fields written for a reason that no consumer needs yet. Each needs a sentence.
INTENTIONAL: dict[str, str] = {
    "rate_samples": "kept for pacing graphs; no consumer yet",
    "backpressure": "in the report for post-hoc analysis; the console prints the rate",
    "cached": "transport statistic; footprint reports the effect instead",
    "coalesced": "transport statistic; same reason as cached",
    "failures": "transport statistic; retries covers what an operator needs",
    "retries": "printed by the transport debug log, not the report",
    "datastores_exposed": "counted by the port scan; the finding carries the detail",
    "feedback_matched": "annotation counter; the finding carries meta.feedback",
    "port_entrypoints": "counted for the port scan summary; findings carry the URLs",
    "ports_open": "same as port_entrypoints",
    "skipped_deadline": "named in the log when it happens; a zero in most reports",
    "skipped_resume": "same as skipped_deadline",
}

_KEY = re.compile(r"""["']([a-z_]+)["']""")


@dataclass
class Contract:
    produced: set[str] = field(default_factory=set)
    read: set[str] = field(default_factory=set)

    #: every string literal seen in consumers, so "unread" means "not even mentioned"
    _mentioned: set[str] = field(default_factory=set)

    @property
    def unread(self) -> list[str]:
        return sorted(self.produced - self._mentioned - set(INTENTIONAL))

    @property
    def missing(self) -> list[str]:
        return sorted(self.read - self.produced)

    def as_dict(self) -> dict:
        return {"produced": len(self.produced), "read": len(self.read),
                "unread": self.unread, "missing": self.missing,
                "intentional": INTENTIONAL}


def produced_keys(source: str | None = None) -> set[str]:
    """The keys ScanStats.as_dict() returns, read from the AST, not from a run."""
    text = source
    if text is None:
        text = (ROOT / "models.py").read_text(encoding="utf-8")
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != "as_dict":
            continue
        parent = getattr(node, "parent", None)
        keys: set[str] = set()
        for inner in ast.walk(node):
            if isinstance(inner, ast.Return) and isinstance(inner.value, ast.Dict):
                for key in inner.value.keys:
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        keys.add(key.value)
        if keys:
            return keys
    return set()


def read_keys(text: str) -> set[str]:
    """Stats keys a consumer reads: stats["x"] and stats.get("x").

    Only the stats-scoped forms count. A bare ["x"] matches every dict in the package,
    which produced three "missing" keys that were report-level fields, not stats keys -
    a checker that cries wolf gets switched off.
    """
    found = set(re.findall(r"""stats\[\s*["']([a-z_]+)["']\s*\]""", text))
    found.update(re.findall(r"""stats\.get\(\s*["']([a-z_]+)["']""", text))
    return found


def check(produced: set[str] | None = None,
          consumers: tuple[str, ...] = CONSUMERS) -> Contract:
    """Cross-check one side against the other. Missing files are skipped, not fatal."""
    contract = Contract(produced=produced if produced is not None else produced_keys())
    mentioned: set[str] = set()
    for pattern in consumers:
        for path in ROOT.glob(pattern):
            if path.name in EXCLUDE or path.name in NOT_SCAN_STATS:
                continue
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            contract.read |= read_keys(text)
            mentioned.update(_KEY.findall(text))
    # "read" is stats-scoped (so missing means "reads a key nobody writes");
    # "mentioned" is what decides unread - a field nobody even names is dead weight.
    contract._mentioned = mentioned  # type: ignore[attr-defined]
    return contract
