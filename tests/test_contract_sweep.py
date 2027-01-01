"""Contract-level coverage for checks whose behaviour tests were lost.

HONEST SCOPE: this file proves that each listed check has a usable contract -
a well-formed id, a name, a remediation, a severity, a cost, and an instance
that can be constructed and asked for its meta. It does **not** prove the check
detects anything; that needs a crafted response per check, which is what the
behaviour tests elsewhere do.

It exists because the recovery replay lost those behaviour tests, and pretending
they were still there is worse than marking them missing. The ids are listed in
WEAK_COVERAGE so a report can say so.
"""

from __future__ import annotations

import pytest

from lowhunt.checks.base import CheckMeta
from lowhunt.models import Severity
from lowhunt.registry import discover

#: Empty on purpose: every check now has a behaviour test. Keep the harness so a
#: future gap can be recorded honestly instead of being papered over.
WEAK_COVERAGE: tuple[str, ...] = ()


@pytest.mark.parametrize("check_id", WEAK_COVERAGE)
def test_contract_is_well_formed(check_id):
    metas = {meta.id: meta for meta in discover()}
    assert check_id in metas, check_id + " is not registered"
    meta = metas[check_id]
    assert isinstance(meta, CheckMeta)
    assert meta.name and meta.summary and meta.remediation
    assert isinstance(meta.severity, Severity)
    assert meta.cost >= 0
    assert meta.id == check_id
