"""The MCP rails: what an agent may ask for is decided before the SDK is imported.

These tests run without the `mcp` package installed on purpose - the rails are
plain functions precisely so they can be pinned down cheaply. The security
property that matters most: with no --allow-target, an agent cannot point the
scanner at anything but loopback, and a glob entry cannot be widened by a
sneaky host that merely *ends with* the pattern.
"""

from __future__ import annotations

import pytest

from lowhunt.mcpserver import (
    INSTALL_HINT,
    Rails,
    parse_rails,
    polite_config,
)


def rails(**kwargs) -> Rails:
    return parse_rails(**kwargs)


class TestParseRails:
    def test_empty_allow_list_is_loopback_only(self):
        r = rails()
        assert r.globs == () and r.networks == ()
        assert r.host_allowed("127.0.0.1")
        assert r.host_allowed("localhost")
        assert not r.host_allowed("example.com")

    def test_a_bad_network_is_a_usage_error_not_a_warning(self):
        with pytest.raises(ValueError, match="bad --allow-target"):
            parse_rails(["10.0.0.0/999"])

    def test_unknown_max_profile_is_rejected(self):
        with pytest.raises(ValueError, match="max-profile"):
            parse_rails([], max_profile="ultra")

    def test_pages_cap_must_be_positive(self):
        with pytest.raises(ValueError, match="max-pages-cap"):
            parse_rails([], max_pages_cap=0)

    def test_profile_cap_defaults_to_standard(self):
        assert rails().max_profile == "standard"


class TestHostAllowed:
    def test_wildcard_matches_subdomains_only(self):
        r = rails(allow_targets=["*.staging.example.com"])
        assert r.host_allowed("app.staging.example.com")
        assert not r.host_allowed("staging.example.com")

    def test_a_suffix_lookalike_cannot_ride_a_glob(self):
        # "evilstaging.example.com".endswith("staging.example.com") is True;
        # the rails must only match on the fnmatch pattern, never bare suffixes.
        r = rails(allow_targets=["*.staging.example.com"])
        assert not r.host_allowed("evilstaging.example.com")

    def test_exact_host_is_exact(self):
        r = rails(allow_targets=["staging.example.com"])
        assert r.host_allowed("staging.example.com")
        assert not r.host_allowed("app.staging.example.com")

    def test_cidr_admits_an_ip_range(self):
        r = rails(allow_targets=["10.0.0.0/24"])
        assert r.host_allowed("10.0.0.55")
        assert not r.host_allowed("10.0.1.55")

    def test_loopback_is_allowed_even_with_a_list(self):
        r = rails(allow_targets=["*.staging.example.com"])
        assert r.host_allowed("127.0.0.1")
        assert r.host_allowed("localhost")

    def test_empty_host_is_never_allowed(self):
        assert not rails().host_allowed("")

    def test_trailing_dot_is_normalised(self):
        r = rails(allow_targets=["staging.example.com"])
        assert r.host_allowed("staging.example.com.")


class TestProfileAndPages:
    def test_cap_standard_allows_quick_and_standard(self):
        r = rails()
        assert r.profile_allowed("quick")
        assert r.profile_allowed("standard")
        assert not r.profile_allowed("full")

    def test_unknown_profile_is_refused(self):
        assert not rails().profile_allowed("turbo")

    def test_full_cap_admits_everything(self):
        r = rails(max_profile="full")
        assert r.profile_allowed("full")

    def test_pages_are_clamped_both_ways(self):
        r = rails(max_pages_cap=25)
        assert r.cap_pages(3) == 3
        assert r.cap_pages(500) == 25
        assert r.cap_pages(0) == 1


class TestPoliteConfig:
    def _config(self, target: str, rate: float = 15.0):
        from lowhunt.config import ScanConfig

        config = ScanConfig()
        config.targets = [target]
        if rate != 15.0:
            config = config.merged({"rate": rate})
        return config

    def test_loopback_keeps_the_library_rate(self):
        config = self._config("http://127.0.0.1:8900")
        assert polite_config(config, rails()).rate == 15.0

    def test_a_real_host_is_capped_at_the_polite_rate(self):
        config = self._config("https://example.com")
        assert polite_config(config, rails()).rate == 5.0

    def test_an_explicitly_slow_rate_stays_slow(self):
        config = self._config("https://example.com", rate=2.0)
        assert polite_config(config, rails()).rate == 2.0

    def test_mixed_targets_are_capped(self):
        config = self._config("http://127.0.0.1:8900")
        config.targets = ["http://127.0.0.1:8900", "https://example.com"]
        assert polite_config(config, rails()).rate == 5.0


class TestServeWithoutSdk:
    def test_missing_mcp_package_prints_the_install_hint(self, capsys):
        """Only meaningful where the SDK is genuinely absent (CI installs no mcp)."""
        import importlib.util

        if importlib.util.find_spec("mcp") is not None:
            pytest.skip("the mcp SDK is installed, so the missing-package branch cannot fire")
        from lowhunt import mcpserver

        code = mcpserver.serve(allow_targets=[])
        assert code == 2
        assert "ascent-b3[mcp]" in capsys.readouterr().out

    def test_a_bad_rail_is_reported_before_the_sdk_is_touched(self, capsys):
        from lowhunt import mcpserver

        code = mcpserver.serve(allow_targets=["10.0.0.0/999"])
        assert code == 2
        assert "bad --allow-target" in capsys.readouterr().out

    def test_the_install_hint_names_the_extra(self):
        assert "pip install" in INSTALL_HINT and "[mcp]" in INSTALL_HINT
