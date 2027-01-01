"""The grading policy for catalogue rows, enforced by tests.

A row proves the page is reachable, not that it skips authentication, so an
upstream critical/high is capped: Medium when the markers look like data, Low
otherwise. The cap has to be visible in the finding, otherwise a reader cannot
tell our judgement from the template author's.
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.exposures import GENERATED
from lowhunt.config import ScanConfig
from lowhunt.exposure_catalog import CONSOLES
from lowhunt.models import Severity, Target
from lowhunt.scope import Scope


def _context(handler) -> CheckContext:
    target = Target.parse("https://example.com/")
    return CheckContext(ScanConfig(targets=[target.url], rate=0), FakeTransport(handler),
                        target, Scope.from_target(target))


def test_capped_rows_are_never_high():
    capped = [row for row in CONSOLES if row.severity_source == "template-capped"]
    assert capped, "the catalogue should still contain generated rows"
    assert all(row.severity in ("LOW", "MEDIUM") for row in capped)


def test_finding_carries_the_grade_source():
    cls = next(c for c in GENERATED if c.entry.severity_source == "template-capped")
    row = cls.entry

    def handler(url: str, kwargs):
        return make_snapshot(url=url, body=b" " + b" ".join(row.markers) + b" ")

    ctx = _context(handler)
    findings = run(cls().run(ctx, ctx.target))
    assert findings, row.id + " should fire on its own markers"
    finding = findings[0]
    assert finding.meta["severity_source"] == "template-capped"
    assert finding.severity in (Severity.LOW, Severity.MEDIUM)


def test_handwritten_rows_keep_their_grade():
    row = next(r for r in CONSOLES if r.severity_source == "handwritten")
    cls = next(c for c in GENERATED if c.entry.id == row.id)

    def handler(url: str, kwargs):
        return make_snapshot(url=url, body=b" " + b" ".join(row.markers) + b" ")

    ctx = _context(handler)
    findings = run(cls().run(ctx, ctx.target))
    assert findings
    assert findings[0].meta["severity_source"] == "handwritten"
    assert findings[0].severity.name == row.severity
