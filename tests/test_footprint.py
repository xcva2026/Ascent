"""The noise figures must be arithmetic, not adjectives."""

from __future__ import annotations

from lowhunt import footprint


def _report(requests: int, pages: int, checks: int = 0, elapsed: float = 10.0,
            findings: int = 0) -> dict:
    return {"stats": {"requests": requests, "pages": pages, "checks_run": checks,
                      "elapsed_s": elapsed},
            "findings": [{}] * findings}


def test_the_ratios_are_computed() -> None:
    result = footprint.measure(_report(600, 10, 1200, 60.0, 3))
    assert result.requests_per_page == 60
    assert result.checks_per_page == 120
    assert result.requests_per_second == 10
    assert result.findings == 3


def test_zero_pages_is_reported_as_missing_not_as_infinity() -> None:
    result = footprint.measure(_report(100, 0))
    assert result.requests_per_page == 0
    assert "pages" in result.missing


def test_zero_elapsed_is_reported_as_missing() -> None:
    result = footprint.measure(_report(100, 5, elapsed=0.0))
    assert result.requests_per_second == 0
    assert "elapsed_s" in result.missing


def test_an_empty_report_says_what_it_could_not_measure() -> None:
    result = footprint.measure({})
    assert result.requests == 0
    assert set(result.missing) >= {"requests", "pages", "elapsed_s"}


def test_a_noisy_scan_is_called_noisy() -> None:
    lines = footprint.verdict(footprint.measure(_report(900, 10, elapsed=60.0)))
    assert any("noisy" in line for line in lines)


def test_a_quiet_scan_is_called_quiet() -> None:
    lines = footprint.verdict(footprint.measure(_report(40, 10, elapsed=40.0)))
    assert lines == ["quiet: within both thresholds"]


def test_a_fast_scan_is_flagged_separately_from_noise() -> None:
    lines = footprint.verdict(footprint.measure(_report(400, 40, elapsed=5.0)))
    assert any("fast" in line for line in lines)
    assert not any("noisy" in line for line in lines)


def test_the_engine_shape_is_the_documented_shape() -> None:
    """The engine feeds footprint.measure(stats.as_dict()); that contract is a test."""
    from lowhunt.models import ScanStats

    stats = ScanStats()
    stats.requests = 600
    stats.pages = 10
    stats.checks_run = 900
    stats.elapsed_s = 30.0
    result = footprint.measure({"stats": stats.as_dict(), "findings": []})
    assert result.requests == 600
    assert result.requests_per_page == 60
    assert result.requests_per_second == 20
    assert "pages" not in result.missing


def test_the_catalogue_share_is_computed_from_planned_work() -> None:
    result = footprint.measure({"stats": {"requests": 100, "pages": 5,
                                          "checks_run": 250, "skipped_catalogue": 750,
                                          "elapsed_s": 10.0}})
    assert result.catalogue_skipped == 750
    assert result.catalogue_share == 0.75
    assert result.requests_per_check == 0.4


def test_a_report_without_the_field_says_so_instead_of_assuming_zero() -> None:
    result = footprint.measure({"stats": {"requests": 10, "pages": 1,
                                          "checks_run": 5, "elapsed_s": 1.0}})
    assert result.catalogue_skipped == 0
    assert "skipped_catalogue" in result.missing


def test_gating_and_cost_are_reported_as_sentences() -> None:
    lines = footprint.verdict(footprint.measure(
        {"stats": {"requests": 300, "pages": 10, "checks_run": 300,
                   "skipped_catalogue": 900, "elapsed_s": 30.0}}))
    assert any("gated: 900" in line for line in lines)
    assert any("75%" in line for line in lines)
    assert any("cost:" in line for line in lines)


def test_only_gating_is_mentioned_when_no_rules_ran() -> None:
    lines = footprint.verdict(footprint.measure(
        {"stats": {"requests": 0, "pages": 0, "checks_run": 0,
                   "skipped_catalogue": 10, "elapsed_s": 0.0}}))
    assert any("gated:" in line for line in lines)
    assert not any("cost:" in line for line in lines)


def test_the_engine_sentence_wins_over_arithmetic() -> None:
    result = footprint.measure({"stats": {
        "requests": 100, "pages": 5, "checks_run": 100,
        "skipped_catalogue": 900, "elapsed_s": 10.0,
        "catalogue_gate_reason": "gated 900 of 1000 row(s) against 2 detected product(s)"}})
    assert result.gate_reason.startswith("gated 900")
    lines = footprint.verdict(result)
    assert "gate: gated 900 of 1000" in " ".join(lines)
    assert not any(line.startswith("gated:") for line in lines)


def test_without_a_reason_the_arithmetic_is_used() -> None:
    result = footprint.measure({"stats": {
        "requests": 100, "pages": 5, "checks_run": 100, "skipped_catalogue": 300,
        "elapsed_s": 10.0}})
    assert result.gate_reason == ""
    assert any(line.startswith("gated: 300") for line in footprint.verdict(result))


def test_nothing_gated_and_no_reason_prints_nothing_about_gating() -> None:
    result = footprint.measure({"stats": {
        "requests": 40, "pages": 10, "checks_run": 50, "skipped_catalogue": 0,
        "elapsed_s": 40.0, "catalogue_gate_reason": ""}})
    lines = footprint.verdict(result)
    assert not any("gate" in line for line in lines)
    # cost is still reported: it is about the executed checks, not about gating
    assert any(line.startswith("cost:") for line in lines)
    assert any("quiet" in line for line in lines)


def test_the_reason_is_carried_in_the_dict() -> None:
    result = footprint.measure({"stats": {
        "requests": 1, "pages": 1, "checks_run": 1, "elapsed_s": 1.0,
        "catalogue_gate_reason": "gating disabled by --no-catalogue-gate"}})
    assert result.as_dict()["gate_reason"].startswith("gating disabled")


def test_thresholds_are_arguments_not_laws() -> None:
    result = footprint.measure({"stats": {"requests": 100, "pages": 10,
                                          "checks_run": 50, "elapsed_s": 10.0}})
    loose = footprint.verdict(result, page_threshold=200, rps_threshold=200)
    tight = footprint.verdict(result, page_threshold=5, rps_threshold=5)
    assert any("quiet" in line for line in loose)
    assert any("noisy" in line for line in tight)
    assert any("fast" in line for line in tight)


def test_the_defaults_still_apply_when_nothing_is_passed() -> None:
    result = footprint.measure({"stats": {"requests": 900, "pages": 10,
                                          "checks_run": 100, "elapsed_s": 60.0}})
    assert any("noisy" in line for line in footprint.verdict(result))


def test_a_nonsense_threshold_is_refused_by_config_validation() -> None:
    from lowhunt.config import ScanConfig

    problems = ScanConfig(targets=["http://h"], noise_requests_per_page=0,
                          noise_requests_per_second=-1).validate()
    assert any("noise_requests_per_page" in problem for problem in problems)
    assert any("noise_requests_per_second" in problem for problem in problems)
