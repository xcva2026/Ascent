"""A per-target probe counter is a bug, not a budget.

Five checks shipped with ``budget_for(ctx, ...)`` and all five failed the same way:
the counter was spent in crawl order, so the page that actually carried the bug was
never probed. The lab could only see it once the fixture grew another page.

``page_budget`` is the shape that survives that: one slot per page under a ceiling.
This test keeps the wrong shape from coming back through a copy-paste.
"""

from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent / "lowhunt" / "checks"


def test_no_check_uses_a_per_target_probe_budget():
    offenders = []
    for path in sorted(ROOT.rglob("*.py")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            if "budget_for(ctx" in line and "page_budget" not in line:
                offenders.append(f"{path.name}:{number}: {line.strip()}")
    assert not offenders, (
        "these checks count probes per target instead of per page "
        "(the counter gets spent in crawl order):\n" + "\n".join(offenders)
    )