"""The gate's only job is to decide whether a catalogue row is worth one request.

Every rule here is a false-negative risk: dropping a row means the product never gets
probed, and the report says nothing about it. So the tests are written from the
"must not drop" side first, and only then from the "should drop" side.
"""

from __future__ import annotations

from lowhunt import gating


def _matches(product: str, tech: set[str]) -> bool:
    return gating._matches(product, tech)


# -- must never drop -------------------------------------------------------------


def test_an_empty_product_keeps_the_row() -> None:
    assert _matches("", {"nginx"}) is True


def test_a_cnvd_style_id_keeps_the_row() -> None:
    # A vulnerability id is not a product name; it cannot be matched, so it is kept.
    assert _matches("CNVD-2021-12345", {"nginx"}) is True
    assert _matches("EDB-12345", {"django"}) is True


def test_a_cve_with_no_cpe_data_keeps_the_row() -> None:
    # Unknown CPE coverage means "no opinion", not "not this stack".
    assert _matches("CVE-1999-0001", {"nginx"}) is True


def test_a_product_that_merely_contains_the_stack_is_kept() -> None:
    assert _matches("nginx", {"nginx/1.24.0"}) is True
    assert _matches("tomcat", {"apache tomcat"}) is True


def test_a_multi_word_product_matches_when_every_token_is_present() -> None:
    assert _matches("internet information server", {"Microsoft-IIS"}) is False
    assert _matches("internet information server",
                    {"microsoft internet information server 10"}) is True


# -- should drop -----------------------------------------------------------------


def test_an_unrelated_product_is_dropped() -> None:
    assert _matches("coldfusion", {"nginx/1.24.0", "PHP/8.2"}) is False


def test_a_two_letter_product_matches_by_substring_and_that_is_the_safe_direction() -> None:
    # "go" is a substring of "django", so this returns True. That keeps a row that
    # may be pointless - the safe direction. The rule that would be dangerous is the
    # opposite one (dropping a row whose product nobody matched), and that is covered
    # by the "must never drop" tests above.
    assert _matches("go", {"django"}) is True


def test_a_partial_token_is_not_enough() -> None:
    # "internet information" alone must not match something that only has "internet".
    assert _matches("internet information server", {"internet explorer"}) is False


# -- the CPE path ----------------------------------------------------------------


def test_a_cve_is_matched_through_the_cpe_index() -> None:
    index = {"apache:tomcat": [{"cve": "CVE-2017-12615", "range": "7.0"}]}
    original = gating.cve_products
    try:
        gating._CVE_PRODUCTS = None
        gating.cve_products = lambda: {"CVE-2017-12615": {"apache", "tomcat"}}
        assert _matches("CVE-2017-12615", {"tomcat/7.0"}) is True
        assert _matches("CVE-2017-12615", {"nginx"}) is False
    finally:
        gating.cve_products = original
        gating._CVE_PRODUCTS = None


def test_the_gate_never_drops_a_hand_written_check() -> None:
    class Meta:
        def __init__(self, check_id: str) -> None:
            self.id = check_id

    class Check:
        def __init__(self, check_id: str) -> None:
            self.meta = Meta(check_id)

    checks = [Check("LH-HDR-003"), Check("LH-NUC-0001")]
    kept, dropped = gating.gate(checks, ["nginx"],
                                product_for=lambda cid: "coldfusion")
    assert dropped == 1
    assert [c.meta.id for c in kept] == ["LH-HDR-003"]


def test_no_detected_stack_keeps_everything() -> None:
    class Meta:
        def __init__(self, check_id: str) -> None:
            self.id = check_id

    class Check:
        def __init__(self, check_id: str) -> None:
            self.meta = Meta(check_id)

    checks = [Check("LH-NUC-0001"), Check("LH-NUC-0002")]
    kept, dropped = gating.gate(checks, [], product_for=lambda cid: "coldfusion")
    assert dropped == 0
    assert len(kept) == 2
