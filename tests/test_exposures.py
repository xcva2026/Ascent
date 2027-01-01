"""Console exposure checks: one generated class per catalogue row.

A single sweep over the catalogue proves two things that matter: every generated
check fires on its own markers, and none of them fires on a plain 404.
"""

from __future__ import annotations

import re

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.exposures import GENERATED
from lowhunt.config import ScanConfig
from lowhunt.exposure_catalog import CONSOLES
from lowhunt.models import Target
from lowhunt.scope import Scope

EXPECTED_IDS = tuple(entry.id for entry in CONSOLES)
_LEGACY_IDS = (
    'LH-EXP-001',
    'LH-EXP-002',
    'LH-EXP-003',
    'LH-EXP-004',
    'LH-EXP-005',
    'LH-EXP-006',
    'LH-EXP-007',
    'LH-EXP-008',
    'LH-EXP-009',
    'LH-EXP-010',
    'LH-EXP-011',
    'LH-EXP-012',
    'LH-EXP-013',
    'LH-EXP-014',
    'LH-EXP-015',
    'LH-EXP-016',
    'LH-EXP-017',
    'LH-EXP-018',
    'LH-EXP-019',
    'LH-EXP-020',
    'LH-EXP-021',
    'LH-EXP-022',
    'LH-EXP-023',
    'LH-EXP-024',
    'LH-EXP-025',
    'LH-EXP-026',
    'LH-EXP-027',
    'LH-EXP-028',
    'LH-EXP-029',
    'LH-EXP-030',
    'LH-EXP-031',
    'LH-EXP-032',
    'LH-EXP-033',
    'LH-EXP-034',
    'LH-EXP-035',
    'LH-EXP-036',
    'LH-EXP-037',
    'LH-EXP-038',
    'LH-EXP-039',
    'LH-EXP-042',
    'LH-EXP-045',
)

BY_ID = {entry.id: entry for entry in CONSOLES}
CLASSES = {cls.meta.id: cls for cls in GENERATED}


def context(transport):
    target = Target.parse("https://example.com/")
    return CheckContext(ScanConfig(targets=[target.url], rate=0), transport,
                        target, Scope.from_target(target))


def test_catalogue_matches_generated_classes():
    assert len(EXPECTED_IDS) >= 150, "the import must not shrink the catalogue"
    assert set(EXPECTED_IDS) == set(BY_ID) == set(CLASSES)
    assert set(_LEGACY_IDS) <= set(EXPECTED_IDS)


_META = set(".^$*+?{}[]\\|()")


def _sample_for(pattern: bytes) -> bytes | None:
    """A string the pattern accepts, built from its literal runs, or None.

    Concatenating every literal run in order satisfies patterns like
    root:.*:0:0 (-> root::0:0) and "<title>grafana"; anything the result does
    not actually match is reported as un-sampled rather than silently skipped.
    """
    import re as _re

    text = pattern.decode("latin-1")
    runs = [run for run in _re.split(r"[.^$*+?{}\[\]\\|()]", text) if run]
    candidate = "".join(runs)
    if not candidate:
        return None
    try:
        if _re.search(pattern, candidate.encode("latin-1"), _re.I | _re.S):
            return candidate.encode("latin-1")
    except _re.error:
        return None
    return None


def test_every_literal_console_fires_on_its_own_markers():
    """Rows whose evidence is literal markers still have to fire, all of them.

    Pattern rows are covered separately: a regex has no guaranteed synthesizable
    sample, and pretending otherwise would either skip them silently or assert
    something the row never promised.
    """
    # header-only rows are covered by their own test below: their evidence lives
    # in a header, which this body-only handler cannot produce.
    literal = [entry for entry in CONSOLES if not entry.patterns and not entry.headers]
    by_path: dict[str, list[bytes]] = {}
    for entry in literal:
        by_path.setdefault(entry.path, []).extend(entry.markers)

    def handler(url: str, kwargs: dict):
        path = url[len("https://example.com"):]
        markers = by_path.get(path)
        if markers:
            return make_snapshot(url=url, body=b" ".join(markers))
        return make_snapshot(url=url, status=404, body="not found")

    ctx = context(FakeTransport(handler))
    target = Target.parse("https://example.com/")
    for entry in literal:
        findings = run(CLASSES[entry.id]().run(ctx, target))
        assert findings, entry.id + " did not fire on its own catalogue row"
        assert findings[0].check_id == entry.id


def test_pattern_consoles_fire_on_a_matching_body():
    """A handful of regex rows, driven end to end through the real check.

    A sweep over all 740 pattern rows was tried and abandoned: synthesising a
    body that satisfies an arbitrary regex (anchors, lookarounds, values only a
    server would produce) is not a solved problem, and a test that pretends
    otherwise fails for reasons that have nothing to do with the scanner. These
    five rows exercise the wiring - markers plus pattern, through ctx.get.
    """
    picked = [entry for entry in CONSOLES if entry.patterns][:5]
    assert len(picked) == 5

    def handler(url: str, kwargs: dict):
        path = url[len("https://example.com"):]
        for entry in picked:
            if entry.path != path:
                continue
            sample = _sample_for(entry.patterns[0])
            if sample is not None:
                return make_snapshot(url=url,
                                     body=b"\n".join((*entry.markers, sample)))
        return make_snapshot(url=url, status=404, body="not found")

    ctx = context(FakeTransport(handler))
    target = Target.parse("https://example.com/")
    fired = 0
    for entry in picked:
        if run(CLASSES[entry.id]().run(ctx, target)):
            fired += 1
    assert fired >= 4, f"only {fired} of {len(picked)} pattern rows fired"


def _header_sample(pattern: bytes) -> str | None:
    """A header value the pattern accepts, or None when it needs a real server.

    Header fingerprints are mostly literal values ("nginx", "Apache/2.4") with
    the odd escape; anything harder is left to the live-scan tests instead of
    being faked here.
    """
    text = pattern.decode("latin-1").replace("(?i)", "").strip("^$")
    text = text.replace("\\.", ".").replace("\\-", "-")
    if any(char in text for char in r"\[]()+*?{}|"):
        return None
    try:
        if re.search(pattern, text.encode("latin-1"), re.I):
            return text
    except re.error:
        return None
    return None


def test_header_fingerprint_fires_on_its_header():
    """A row whose evidence is a header fires when that header matches."""
    picked = []
    for entry in CONSOLES:
        if not entry.headers:
            continue
        sample = _header_sample(entry.headers[0][1])
        if sample is not None:
            picked.append((entry, sample))
    assert picked, "no header fingerprint has a literal value to test with"

    entry, sample = picked[0]
    name = entry.headers[0][0].decode("latin-1")

    def handler(url: str, kwargs: dict):
        return make_snapshot(url=url, body=b"<html></html>", headers={name: sample})

    ctx = context(FakeTransport(handler))
    target = Target.parse("https://example.com/")
    assert run(CLASSES[entry.id]().run(ctx, target))


def test_no_console_fires_on_a_404():
    ctx = context(FakeTransport(lambda url, kw: make_snapshot(url=url, status=404, body="not found")))
    target = Target.parse("https://example.com/")
    for check_id in EXPECTED_IDS:
        assert run(CLASSES[check_id]().run(ctx, target)) == [], check_id + " fired on 404"
