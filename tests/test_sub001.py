"""LH-SUB-001 logic, proven without a resolver (A9, not registered)."""

from __future__ import annotations

from conftest import run

from lowhunt.checks._pending.lh_sub_001 import SubdomainTakeoverCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target


def check(cname: str):
    made = SubdomainTakeoverCheck()
    made.resolve = lambda host: cname
    config = ScanConfig(targets=["https://shop.example.com"])
    target = Target.parse("https://shop.example.com")

    class Ctx:
        root = "https://shop.example.com"

    return run(made.run(Ctx(), target))


def test_a_claimable_cname_is_reported():
    findings = check("acme.s3.amazonaws.com")
    assert findings and findings[0].meta["service"] == "AWS S3"


def test_an_ordinary_cname_is_silent():
    assert check("cdn.example.net") == []


def test_no_cname_is_silent():
    assert check("") == []


def test_a_resolver_failure_is_not_a_finding():
    made = SubdomainTakeoverCheck()

    def boom(host):
        raise OSError("dns down")

    made.resolve = boom
    config = ScanConfig(targets=["https://shop.example.com"])
    target = Target.parse("https://shop.example.com")

    class Ctx:
        root = "https://shop.example.com"

    assert run(made.run(Ctx(), target)) == []
