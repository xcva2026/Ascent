"""Perception: a short list of rules that could plausibly fire here."""

from __future__ import annotations

from lowhunt import perceive

SURFACE = {
    "tech": ["Python"],
    "forms": 2,
    "params": ["q", "name"],
    "endpoints": ["/search", "/login", "/api/items"],
}


def test_input_parameters_bring_the_injection_families() -> None:
    decision = perceive.for_surface(SURFACE, ["LH-XSS-001", "LH-SQL-001"])
    assert set(decision.ids()) == {"LH-XSS-001", "LH-SQL-001"}
    assert "input parameters" in decision.why["LH-XSS-001"]


def test_a_form_brings_the_csrf_and_write_rules() -> None:
    decision = perceive.for_surface(SURFACE, ["LH-CSR-001", "LH-HPP-001"])
    assert "LH-CSR-001" in decision.ids()


def test_an_api_path_brings_the_documentation_rules() -> None:
    decision = perceive.for_surface(SURFACE, ["LH-DOC-001", "LH-COR-001"])
    assert "LH-DOC-001" in decision.ids()


def test_the_always_relevant_families_are_never_dropped() -> None:
    decision = perceive.for_surface({}, ["LH-HDR-003", "LH-CKI-001", "LH-TLS-001"])
    assert set(decision.ids()) == {"LH-HDR-003", "LH-CKI-001", "LH-TLS-001"}
    assert all("any site" in reason for reason in decision.why.values())


def test_a_check_with_no_signal_is_left_out() -> None:
    decision = perceive.for_surface({"params": ["q"]}, ["LH-NUC-0001"])
    assert decision.ids() == []


def test_the_list_is_capped_and_ordered_by_score() -> None:
    ids = ["LH-XSS-%03d" % i for i in range(40)]
    decision = perceive.for_surface(SURFACE, ids)
    assert len(decision.ids()) <= perceive.MAX_CANDIDATES
    scores = [score for score, _ in decision.checks]
    assert scores == sorted(scores, reverse=True)


def test_a_session_brings_the_authorisation_rules() -> None:
    authed = dict(SURFACE, authenticated=True)
    decision = perceive.for_surface(authed, ["LH-ATHN-001", "LH-IDR-001"])
    assert set(decision.ids()) == {"LH-ATHN-001", "LH-IDR-001"}


def test_without_a_session_those_rules_are_not_offered() -> None:
    decision = perceive.for_surface(SURFACE, ["LH-ATHN-001", "LH-IDR-001"])
    assert decision.ids() == []
