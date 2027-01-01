"""The lab skeleton must be honest, inert, and cheap to extend.

Three things are worth pinning before any family graduates:

* every declared defect names a check that actually exists - a typo here would turn
  a product miss into an untested row, silently;
* ids are unique per family, and the family code matches the module it sits in;
* nothing declared has started running: milestone stays planned and the pending
  check id stays out of the registry.
"""

from __future__ import annotations

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))


def test_a_family_that_accepts_writes_also_deletes_them():
    """--aggressive writes, then cleans up. A fixture with PUT but no DELETE cannot.

    The lab is where that contract is cheapest to state: a family that opts into
    writes must also implement the removal, or every aggressive scan leaves an
    artefact behind on its own fixture and nobody notices.
    """
    offenders = [
        key for key, module in FAMILIES.items()
        if hasattr(module, "handle_put") and not hasattr(module, "handle_delete")
    ]
    assert not offenders, f"families accepting PUT without DELETE: {offenders}"
from lab import defects as lab_defects
from lab.fixtures import FAMILIES, all_defects

from lowhunt.registry import discover


def _known_check_ids() -> set[str]:
    return {meta.id for meta in discover()}


def test_every_family_module_is_wired_and_prefixed():
    for code, module in FAMILIES.items():
        declared = module.DEFECTS
        assert declared, code + " declares no defect"
        assert all(d.family == "WSTG-" + code for d in declared), code


def test_defect_ids_are_unique():
    assert lab_defects.duplicate_ids(all_defects()) == []


def test_every_expectation_names_a_registered_check():
    missing = lab_defects.unknown_expectations(all_defects(), _known_check_ids())
    assert missing == [], missing


def test_every_defect_has_a_path_and_a_summary():
    for defect in all_defects():
        assert defect.path.startswith("/"), defect.id
        assert defect.summary.strip(), defect.id


def _answers(module, path: str) -> bool:
    """True when the family can produce a response for this path.

    A static ROUTES entry is the common case; an echo endpoint (the reflection
    rules need one) answers through handle() instead, so asking it directly is
    the only honest way to know the route exists.
    """
    # A defect may name its parameter (?id=) so the runner shows the sink, and two
    # catalogue rows carry a fragment (/#/overview) that a browser never sends. The
    # router only ever sees the path, so both suffixes are stripped here.
    route = path.split("#")[0].split("?")[0] or "/"
    if route in getattr(module, "ROUTES", {}):
        return True
    dynamic = getattr(module, "handle", None)
    # A body-shaped family answers through handle_post / handle_xml instead: the
    # method is part of the defect, so "is this served" has to ask the right hook.
    for name in ("handle_post", "handle_put", "handle_xml"):
        hook = getattr(module, name, None)
        if hook is None:
            continue
        try:
            if name == "handle_xml":
                if hook(route, "") is not None:
                    return True
            elif hook(route, {}) is not None:
                return True
        except Exception:
            continue
    if dynamic is None:
        return False
    try:
        # identity families read the request headers, so the handler may take three
        # arguments; asking with an empty dict is still a real answer.
        import inspect
        if len(inspect.signature(dynamic).parameters) >= 3:
            return dynamic(route, {}, {}) is not None
        return dynamic(route, {}) is not None
    except Exception:
        return False


def test_seeded_defects_are_actually_served():
    # A row may only claim seeded once its family can answer for it, and a row
    # that is still planned must not be quietly served - both directions fail
    # loudly here instead of in a recall number nobody re-derives.
    for code, module in FAMILIES.items():
        for defect in module.DEFECTS:
            answered = _answers(module, defect.path)
            if defect.milestone == lab_defects.SEEDED:
                assert answered, defect.id + " is seeded but its path answers nothing"
            elif defect.milestone == lab_defects.DEMOTED:
                # a demoted row keeps its live repro on purpose: the origin still
                # misbehaves, only the check fails to prove it in a full scan.
                assert answered, defect.id + " is demoted but lost its fixture"
            else:
                assert not answered, defect.id + " is planned but already served"


def test_every_family_carries_a_real_share():
    # A family with one row proves nothing about its rules; two is the floor. The
    # 110 total is tracked in docs/wstg/COVERAGE.md, not asserted here, because a
    # number in a test that trails reality invites lowering the test.
    for code, module in FAMILIES.items():
        assert len(module.DEFECTS) >= 2, code + " declares fewer than two defects"
    assert len(all_defects()) >= 45


def test_pending_check_is_not_registered():
    assert "LH-UNA-001" not in _known_check_ids()


# proof and rulehealth graduated out of this file: both have behaviour now, with
# tests/test_proof.py and tests/test_rulehealth.py covering them. The remaining
# scaffolds are pinned in tests/test_scaffolding.py.
