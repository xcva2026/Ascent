"""A2: an IDOR needs two identities that actually differ.

The failure modes this pins down are the ones that make IDOR checks infamous:
firing when both identities see different records (correct behaviour), when the
page is simply public (that is LH-AUT-001, not IDOR), and when only one identity
is configured (nothing to compare - stay silent).
"""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt import identities
from lowhunt.checks.base import CheckContext
from lowhunt.checks.idor import CrossIdentityAccessCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.scope import Scope

TARGET = Target.parse("https://example.com")


def _config(**auth: object) -> ScanConfig:
    block = {
        "identities": [{"name": "alice", "cookie": "session=a"},
                       {"name": "bob", "cookie": "session=b"}],
        "idor_paths": ["/orders/1"],
    }
    block.update(auth)
    return ScanConfig(targets=["https://example.com"], rate=0, auth=block)


def _ctx(config: ScanConfig, handler) -> CheckContext:
    return CheckContext(config, FakeTransport(handler), TARGET, Scope.from_target(TARGET))


def _handler(*, alice: str, bob: str, guest_status: int = 401, guest_body: str = "denied"):
    def handler(url: str, kwargs: dict):
        cookie = (kwargs.get("headers") or {}).get("Cookie", "")
        if cookie == "session=a":
            return make_snapshot(url=url, body=alice)
        if cookie == "session=b":
            return make_snapshot(url=url, body=bob)
        return make_snapshot(url=url, status=guest_status, body=guest_body)
    return handler


def test_identical_bytes_for_two_identities_is_high():
    ctx = _ctx(_config(), _handler(alice="order 1 owner alice", bob="order 1 owner alice"))
    found = run(CrossIdentityAccessCheck().run(ctx, TARGET))
    assert len(found) == 1
    assert found[0].severity is Severity.HIGH
    assert found[0].confidence is Confidence.CONFIRMED


def test_different_records_are_silent():
    ctx = _ctx(_config(), _handler(alice="order 1 owner alice", bob="order 1 owner bob"))
    assert run(CrossIdentityAccessCheck().run(ctx, TARGET)) == []


def test_public_resource_is_not_an_idor():
    ctx = _ctx(_config(), _handler(alice="public page", bob="public page",
                                   guest_status=200, guest_body="public page"))
    assert run(CrossIdentityAccessCheck().run(ctx, TARGET)) == []


def test_one_identity_makes_no_requests():
    config = _config(identities=[{"name": "alice", "cookie": "session=a"}])
    transport = FakeTransport(_handler(alice="x", bob="x"))
    ctx = CheckContext(config, transport, TARGET, Scope.from_target(TARGET))
    assert run(CrossIdentityAccessCheck().run(ctx, TARGET)) == []
    assert transport.calls == []


def test_identical_identities_are_refused_by_the_helper():
    config = _config(identities=[{"name": "a", "cookie": "s=1"},
                                 {"name": "b", "cookie": "s=1"}])
    assert identities.from_config(config) == []
    transport = FakeTransport(_handler(alice="x", bob="x"))
    ctx = CheckContext(config, transport, TARGET, Scope.from_target(TARGET))
    assert run(CrossIdentityAccessCheck().run(ctx, TARGET)) == []
    assert transport.calls == []


def test_resources_accept_absolute_relative_and_comma_strings():
    config = _config(idor_paths=["/a", "b", "https://example.com/c"])
    assert identities.resources(config, TARGET) == [
        "https://example.com/a", "https://example.com/b", "https://example.com/c",
    ]
    comma = _config(idor_paths="/x, /y")
    assert identities.resources(comma, TARGET) == [
        "https://example.com/x", "https://example.com/y",
    ]


def test_anonymous_denied_but_identical_bytes_reports_the_pair():
    ctx = _ctx(_config(), _handler(alice="secret", bob="secret", guest_status=403))
    found = run(CrossIdentityAccessCheck().run(ctx, TARGET))
    assert found and "alice" in found[0].summary and "bob" in found[0].summary
