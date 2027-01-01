"""Deriving resource paths, so the cross-identity check can run unlisted."""

from __future__ import annotations

from conftest import FakeTransport, make_snapshot, run

from lowhunt import identities
from lowhunt.checks.base import CheckContext
from lowhunt.checks.idor import CrossIdentityAccessCheck
from lowhunt.config import ScanConfig
from lowhunt.idorpaths import MAX_CANDIDATES, derive, looks_like_resource
from lowhunt.models import Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"


def test_a_numeric_segment_is_a_resource() -> None:
    assert looks_like_resource("/orders/123")
    assert looks_like_resource("/users/9f8e7d6c-1111-2222-3333-444455556666/profile")
    assert looks_like_resource("/api/items?id=42")


def test_collections_pages_and_assets_are_not_resources() -> None:
    assert not looks_like_resource("/orders")
    assert not looks_like_resource("/")
    assert not looks_like_resource("/static/app.js")
    assert not looks_like_resource("/account/me")
    assert not looks_like_resource("/search?id=abc")


def test_derivation_deduplicates_and_caps() -> None:
    paths = ["/orders/%d" % i for i in range(MAX_CANDIDATES + 5)] + ["/orders/1"]
    derived = derive(paths)
    assert len(derived) == MAX_CANDIDATES
    assert len(set(derived)) == len(derived)


def test_derivation_ignores_absolute_urls_and_junk() -> None:
    assert derive(["https://e.com/orders/1", "", None, "orders/1"]) == []


def test_resources_falls_back_to_derived_candidates() -> None:
    target = Target.parse(SITE)
    urls = identities.resources(ScanConfig(), target, extra=["/orders/7"])
    assert urls == [SITE + "/orders/7"]


def test_an_explicit_list_wins_over_derived_candidates() -> None:
    target = Target.parse(SITE)
    config = ScanConfig(auth={"idor_paths": ["/explicit/1"]})
    assert identities.resources(config, target, extra=["/derived/2"]) == [
        SITE + "/explicit/1"]


def test_the_check_uses_derived_paths_when_none_are_listed() -> None:
    seen: list[str] = []

    def handler(url, kwargs):
        seen.append(url)
        headers = kwargs.get("headers") or {}
        # Anonymous is refused, both identities get the same record: that pair is
        # the leak this rule is about (an unauthenticated page is LH-AUT-001 job).
        if not headers.get("Cookie"):
            return make_snapshot(url=url, status=401, body="login required")
        return make_snapshot(url=url, body="<html><body>record 1</body></html>",
                             headers={"Content-Type": "text/html"})

    target = Target.parse(SITE)
    config = ScanConfig(targets=[SITE], rate=0,
                        auth={"identities": [{"cookie": "sid=alice"},
                                              {"cookie": "sid=bob"}]})
    ctx = CheckContext(config, FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    ctx.scratch_set("endpoints.idor", ("/orders/1",))
    findings = run(CrossIdentityAccessCheck().run(ctx, target))
    assert any("/orders/1" in url for url in seen)
    assert findings, "identical bodies for two identities is the finding"


def test_without_listed_or_derived_paths_nothing_is_probed() -> None:
    seen: list[str] = []

    def handler(url, kwargs):
        seen.append(url)
        return make_snapshot(url=url, body="ok")

    target = Target.parse(SITE)
    config = ScanConfig(targets=[SITE], rate=0,
                        auth={"identities": [{"cookie": "a=1"}, {"cookie": "b=2"}]})
    ctx = CheckContext(config, FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    assert run(CrossIdentityAccessCheck().run(ctx, target)) == []
