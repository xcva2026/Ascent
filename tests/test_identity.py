"""One consistent stranger per target, chosen without keeping state."""

from __future__ import annotations

from lowhunt import identity


def test_the_same_host_always_gets_the_same_profile() -> None:
    assert identity.profile_for("example.com") == identity.profile_for("EXAMPLE.com")


def test_a_set_of_hosts_produces_several_distinct_identities() -> None:
    hosts = ["a.example", "b.example", "c.example", "d.example", "e.example",
             "f.example", "g.example", "h.example"]
    identities = {(identity.profile_for(host)["User-Agent"],
                   identity.profile_for(host)["Accept-Language"]) for host in hosts}
    # Eight hosts over four user agents and four languages: a single index would give
    # ~4 combinations at best; two indices give up to 16.
    assert len(identities) >= 5


def test_the_profile_is_internally_consistent() -> None:
    for profile in identity.PROFILES:
        ua = profile["User-Agent"]
        if "Chrome" in ua and "Edg/" not in ua:
            # a Chrome UA claims Client Hints or claims nothing at all
            assert "Sec-CH-UA" in profile
        if "Firefox" in ua:
            assert "Sec-CH-UA" not in profile


def test_a_caller_supplied_header_is_never_overwritten() -> None:
    merged = identity.headers_for("h", {"User-Agent": "mine"})
    assert merged["User-Agent"] == "mine"


def test_base_headers_survive_the_merge() -> None:
    merged = identity.headers_for("h", {"Accept": "*/*"})
    assert merged["Accept"] == "*/*"
    assert merged["User-Agent"]


def test_the_transport_carries_the_identity_into_its_headers() -> None:
    from lowhunt.config import ScanConfig
    from lowhunt.transport import Transport

    transport = Transport(ScanConfig(targets=["http://h"], rotate_identity=True))
    applied = transport.apply_identity("example.com")
    headers = transport._client_kwargs(with_cookies=True)["headers"]
    assert headers["User-Agent"] == applied["User-Agent"]
    assert headers["User-Agent"] == identity.profile_for("example.com")["User-Agent"]


def test_without_rotation_the_headers_are_untouched() -> None:
    from lowhunt.config import ScanConfig
    from lowhunt.transport import Transport

    transport = Transport(ScanConfig(targets=["http://h"]))
    headers = transport._client_kwargs(with_cookies=True)["headers"]
    # The shipped default already looks like a browser with a lowhunt suffix; what
    # matters is that it is not replaced by a rotated profile.
    assert headers["User-Agent"] == ScanConfig(targets=["http://h"]).base_headers[
        "User-Agent"]
