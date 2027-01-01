"""A gate count cannot say why it is zero; the reason can."""

from __future__ import annotations

from lowhunt import gating


class _Meta:
    def __init__(self, check_id: str) -> None:
        self.id = check_id


class _Check:
    def __init__(self, check_id: str) -> None:
        self.meta = _Meta(check_id)


def _product_for(mapping: dict[str, str]):
    return lambda check_id: mapping.get(check_id, "")


def test_no_detected_stack_says_so_instead_of_claiming_success() -> None:
    kept, dropped, why = gating.gate_with_reason([_Check("LH-NUC-0001")], [])
    assert dropped == 0
    assert "no stack identified" in why


def test_a_real_cut_reports_what_it_cut_against() -> None:
    rows = [_Check("LH-NUC-0001"), _Check("LH-NUC-0002"), _Check("LH-HDR-003")]
    mapping = {"LH-NUC-0001": "coldfusion", "LH-NUC-0002": "nginx"}
    kept, dropped, why = gating.gate_with_reason(
        rows, ["nginx/1.24"], _product_for(mapping))
    assert dropped == 1
    assert "gated 1 of 3" in why
    assert "1 detected product" in why


def test_a_stack_that_matches_everything_says_nothing_was_gated() -> None:
    rows = [_Check("LH-NUC-0001")]
    kept, dropped, why = gating.gate_with_reason(
        rows, ["nginx"], _product_for({"LH-NUC-0001": "nginx"}))
    assert dropped == 0
    assert "nothing gated" in why


def test_the_reason_reaches_the_report_stats() -> None:
    from lowhunt.models import ScanStats

    stats = ScanStats()
    stats.catalogue_gate_reason = "gated 10 of 20 row(s) against 2 detected product(s)"
    assert stats.as_dict()["catalogue_gate_reason"].startswith("gated 10")
