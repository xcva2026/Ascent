"""A configured feature that cannot work must say so before the scan starts."""

from __future__ import annotations

from types import SimpleNamespace

from lowhunt import preflight


def _config(**kwargs) -> SimpleNamespace:
    base = {"proxy_pool": "", "render": False, "ai_payloads": False,
            "ai_plan": False, "port_scan": False}
    base.update(kwargs)
    return SimpleNamespace(**base)


def test_a_healthy_configuration_has_nothing_to_say() -> None:
    verdict = preflight.check(_config(), {"knowledge": True, "browser": True,
                                          "socks5": True, "ollama": True, "dns": True})
    assert verdict.ok
    assert verdict.warnings == []


def test_a_missing_knowledge_base_blocks() -> None:
    verdict = preflight.check(_config(), {"knowledge": False})
    assert verdict.ok is False
    assert "knowledge base is missing" in verdict.blockers[0]


def test_a_pool_of_only_socks5_entries_blocks() -> None:
    verdict = preflight.check(_config(proxy_pool="socks5://127.0.0.1:1080"),
                              {"knowledge": True, "socks5": False})
    assert verdict.ok is False
    assert "nothing can be sent" in verdict.blockers[0]


def test_a_mixed_pool_warns_instead_of_blocking() -> None:
    verdict = preflight.check(
        _config(proxy_pool="http://127.0.0.1:3128,socks5://127.0.0.1:1080"),
        {"knowledge": True, "socks5": False})
    assert verdict.ok is True
    assert "socksio is not installed" in verdict.warnings[0]


def test_an_http_proxy_pool_does_not_warn_about_socks() -> None:
    verdict = preflight.check(_config(proxy_pool="http://127.0.0.1:3128"),
                              {"knowledge": True, "socks5": False})
    assert verdict.warnings == []


def test_render_without_a_browser_warns() -> None:
    verdict = preflight.check(_config(render=True),
                              {"knowledge": True, "browser": False})
    assert any("--render" in warning for warning in verdict.warnings)


def test_a_model_option_without_ollama_warns() -> None:
    verdict = preflight.check(_config(ai_plan=True),
                              {"knowledge": True, "ollama": False})
    assert any("ollama" in warning for warning in verdict.warnings)


def test_unknown_capabilities_never_block_or_warn() -> None:
    verdict = preflight.check(_config(render=True, proxy_pool="socks5://h:1"), {})
    assert verdict.ok
    assert verdict.warnings == []


def test_unlimited_rate_with_a_huge_page_budget_warns() -> None:
    verdict = preflight.check(_config(rate=0, max_pages=2000), {"knowledge": True})
    assert any("hammer the target" in warning for warning in verdict.warnings)


def test_aggressive_with_a_huge_directory_list_warns() -> None:
    verdict = preflight.check(_config(aggressive=True, dir_brute=20000),
                              {"knowledge": True})
    assert any("looks like an attack" in warning for warning in verdict.warnings)


def test_a_big_list_against_a_remote_host_warns() -> None:
    verdict = preflight.check(
        _config(dir_brute=5000, targets=["https://example.com/"]), {"knowledge": True})
    assert any("2000+ entries" in warning for warning in verdict.warnings)


def test_a_big_list_against_loopback_does_not_warn() -> None:
    verdict = preflight.check(
        _config(dir_brute=5000, targets=["http://127.0.0.1:8080/"]),
        {"knowledge": True})
    assert verdict.warnings == []


def test_the_loopback_detection_handles_ports_and_schemes() -> None:
    assert preflight._all_loopback(_config(targets=["http://127.0.0.1:9000/x"]))
    assert preflight._all_loopback(_config(targets=["localhost:3000"]))
    assert not preflight._all_loopback(_config(targets=["https://example.com"]))
    assert not preflight._all_loopback(_config(targets=["http://127.0.0.1", "https://e.com"]))


def test_render_with_zero_concurrency_is_a_contradiction() -> None:
    verdict = preflight.check(_config(render=True, render_concurrency=0),
                              {"knowledge": True, "browser": True})
    assert any("no page will be rendered" in warning for warning in verdict.warnings)


def test_autoscale_growth_without_a_rate_has_no_ceiling() -> None:
    verdict = preflight.check(_config(autoscale_growth=True, rate=0.0),
                              {"knowledge": True})
    assert any("no ceiling" in warning for warning in verdict.warnings)


def test_gating_off_with_the_full_profile_is_flagged() -> None:
    verdict = preflight.check(_config(catalogue_gate=False, profile="full"),
                              {"knowledge": True})
    assert any("~8,000 catalogue probes" in warning for warning in verdict.warnings)


def test_gating_off_with_quick_profile_is_silent() -> None:
    verdict = preflight.check(_config(catalogue_gate=False, profile="quick"),
                              {"knowledge": True})
    assert not any("catalogue probes" in warning for warning in verdict.warnings)


def test_the_happy_path_stays_silent() -> None:
    verdict = preflight.check(
        _config(render=True, render_concurrency=2, autoscale_growth=False, rate=5.0,
                catalogue_gate=True, profile="standard"),
        {"knowledge": True, "browser": True})
    assert verdict.warnings == []


def test_the_table_is_the_only_list_of_rules() -> None:
    names = [rule["name"] for rule in preflight.describe()]
    assert len(names) == len(set(names)), "duplicate rule names"
    assert len(names) == len(preflight.RULES)
    assert "knowledge-present" in names


def test_every_rule_has_a_name_and_a_full_sentence() -> None:
    for rule in preflight.describe():
        assert rule["name"] and "-" in rule["name"]
        assert len(rule["message"]) > 25
        # messages are fragments after "warning: " / "error: "; they may open with a
        # lowercase word or with a flag name like --render
        assert rule["message"].lstrip("-")[0].isalpha()


def test_a_broken_predicate_is_skipped_not_fatal() -> None:
    class Boom:
        def __getattr__(self, name):
            raise RuntimeError("nope")

    verdict = preflight.check(Boom(), {})
    assert verdict.ok is True
    assert verdict.warnings == []
