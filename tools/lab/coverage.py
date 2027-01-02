"""Which hand-written checks have a lab row, and which deliberately do not.

The gate answers "does every family still fire". It cannot answer "is every check
still alive", because the lab only ever exercises what a fixture can serve. This module
makes that gap explicit: a check is either covered by a row, or listed here with the
reason a lab cannot cover it, or uncovered - and uncovered is printed on every run so
it cannot quietly grow.
"""

from __future__ import annotations

import pathlib
import re

__all__ = ["NOT_APPLICABLE", "dynamic", "expected_ids", "report"]

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"

#: Checks a page-based laboratory cannot exercise, with the reason it cannot.
NOT_APPLICABLE: dict[str, str] = {
    "LH-TLS-002": "the lab speaks plaintext HTTP",
    "LH-TLS-003": "needs a server that negotiates TLS 1.0",
    "LH-TLS-004": "needs a server offering weak cipher suites",
    "LH-TLS-006": "lab certificate is RSA-2048/SHA-256; covered by tests/test_checks_hardening.py",
    "LH-EML-001": "needs a real DNS zone with a large TXT record",
    "LH-EML-002": "needs a real DNS zone (MTA-STS TXT record); covered by tests/test_mail_depth.py",
    "LH-EML-003": "needs a real DNS zone (TLS-RPT TXT record); covered by tests/test_mail_depth.py",
    "LH-EML-004": "needs a real DNS zone (DKIM selector TXT records); covered by tests/test_mail_depth.py",
    "LH-DS-001": "needs a datastore port; covered by tests/test_datastore.py",
    "LH-CVE-001": "needs a pinned component version; covered by tests/test_cveknown.py",
}

#: Families whose ids are generated at import time, so a literal grep cannot see them.
DYNAMIC_PREFIXES = ("LH-EXP-",)


def dynamic(check_id: str) -> bool:
    return any(check_id.startswith(prefix) for prefix in DYNAMIC_PREFIXES)


def expected_ids() -> set[str]:
    """Every check id mentioned anywhere in the fixtures."""
    found: set[str] = set()
    for path in FIXTURES.glob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        found.update(re.findall(r"LH-[A-Z]+-\d{3}", text))
    return found


def report(ids: list[str] | None = None) -> dict:
    """covered / not applicable / uncovered, for the hand-written checks only."""
    if ids is None:
        from lowhunt.registry import discover

        ids = [meta.id for meta in discover()]
    handwritten = [check for check in ids if not check.startswith("LH-NUC-")]
    covered = expected_ids()
    in_lab = sorted(check for check in handwritten if check in covered)
    exempt = sorted(check for check in handwritten
                    if check not in covered and check in NOT_APPLICABLE)
    generated = sorted(check for check in handwritten
                       if check not in covered and dynamic(check))
    uncovered = sorted(check for check in handwritten
                       if check not in covered and check not in NOT_APPLICABLE
                       and not dynamic(check))
    return {"handwritten": len(handwritten), "in_lab": len(in_lab),
            "not_applicable": len(exempt), "dynamic": len(generated),
            "uncovered": len(uncovered), "uncovered_ids": uncovered}
