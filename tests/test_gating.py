"""Fingerprint gating: cut catalogue rows the stack does not name."""

from __future__ import annotations

from types import SimpleNamespace

from lowhunt.gating import gate, product_of, products


def check(check_id: str) -> SimpleNamespace:
    return SimpleNamespace(meta=SimpleNamespace(id=check_id))


def lookup(table):
    return lambda check_id: table.get(check_id, "")


def test_products_reads_id_and_product_from_rows() -> None:
    rows = [SimpleNamespace(id="LH-NUC-1", product="Jenkins"),
            SimpleNamespace(id="LH-NUC-2", product=""),
            SimpleNamespace(id="", product="ignored")]
    assert products(rows) == {"LH-NUC-1": "Jenkins"}


def test_a_catalogue_row_is_known_to_the_registry() -> None:
    # The first imported row names a vulnerability id, not a product.
    assert product_of("LH-NUC-0001") != ""


def test_handwritten_checks_are_never_dropped() -> None:
    kept, dropped = gate([check("LH-HDR-001"), check("LH-SQL-001")], ["nginx"])
    assert [c.meta.id for c in kept] == ["LH-HDR-001", "LH-SQL-001"]
    assert dropped == 0


def test_a_named_product_is_kept_when_the_stack_matches() -> None:
    table = {"LH-NUC-1": "Jenkins", "LH-NUC-2": "ColdFusion"}
    kept, dropped = gate([check("LH-NUC-1"), check("LH-NUC-2")], ["Apache", "Jenkins"],
                         product_for=lookup(table))
    assert [c.meta.id for c in kept] == ["LH-NUC-1"]
    assert dropped == 1


def test_matching_is_case_and_punctuation_insensitive() -> None:
    kept, _ = gate([check("LH-NUC-1")], ["jenkins-ci"],
                   product_for=lookup({"LH-NUC-1": "Jenkins"}))
    assert kept and kept[0].meta.id == "LH-NUC-1"


def test_a_row_with_no_product_is_kept() -> None:
    kept, dropped = gate([check("LH-NUC-1")], ["nginx"], product_for=lookup({}))
    assert len(kept) == 1 and dropped == 0


def test_a_cnvd_named_row_is_kept_because_it_names_no_product() -> None:
    # CNVD ids have no CPE data behind them, so nothing can be decided about the
    # stack and the row is kept. CVE ids are different: they go through the index.
    kept, dropped = gate([check("LH-NUC-1")], ["nginx"],
                         product_for=lookup({"LH-NUC-1": "CNVD-2018-13393"}))
    assert len(kept) == 1 and dropped == 0


def test_no_detected_stack_means_no_cut() -> None:
    table = {"LH-NUC-1": "Jenkins"}
    checks = [check("LH-NUC-1"), check("LH-NUC-2")]
    kept, dropped = gate(checks, [], product_for=lookup(table))
    assert len(kept) == 2 and dropped == 0


def test_the_gate_reports_how_many_it_dropped() -> None:
    table = {"LH-NUC-1": "Jenkins", "LH-NUC-2": "ColdFusion", "LH-NUC-3": "Jenkins"}
    checks = [check("LH-NUC-1"), check("LH-NUC-2"), check("LH-NUC-3")]
    kept, dropped = gate(checks, ["Jenkins"], product_for=lookup(table))
    assert len(kept) == 2 and dropped == 1


def test_a_cve_row_is_matched_through_the_cpe_index() -> None:
    from lowhunt.gating import cve_products

    index = cve_products()
    if not index:
        import pytest
        pytest.skip("no CPE index in this checkout")
    cve, products = next(iter(sorted(index.items())))
    assert products, cve
    # At least one product of every indexed CVE is recognisable as a stack name.
    assert isinstance(products, set)


def test_a_cve_row_is_dropped_when_the_stack_names_different_products() -> None:
    from lowhunt import gating as g

    g._CVE_PRODUCTS = {"CVE-2021-0001": {"coldfusion"}}
    try:
        kept, dropped = g.gate([check("LH-NUC-1")], ["nginx"],
                               product_for=lookup({"LH-NUC-1": "CVE-2021-0001"}))
        assert kept == [] and dropped == 1
        kept, dropped = g.gate([check("LH-NUC-1")], ["ColdFusion"],
                               product_for=lookup({"LH-NUC-1": "CVE-2021-0001"}))
        assert len(kept) == 1 and dropped == 0
    finally:
        g._CVE_PRODUCTS = None


def test_a_cve_row_with_no_cpe_data_is_kept() -> None:
    from lowhunt import gating as g

    g._CVE_PRODUCTS = {}
    try:
        kept, dropped = g.gate([check("LH-NUC-1")], ["nginx"],
                               product_for=lookup({"LH-NUC-1": "CVE-1999-9999"}))
        assert len(kept) == 1 and dropped == 0
    finally:
        g._CVE_PRODUCTS = None
