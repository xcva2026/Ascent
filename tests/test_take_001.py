"""LH-TAKE-001: a CNAME that ends at a claimable service, proven offline."""

from __future__ import annotations

import json

from conftest import FakeTransport, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.subdomain import FIXTURE_VAR, SubdomainTakeoverCheck, fixture_map
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.scope import Scope


def ctx_for(url: str = "https://shop.example.com") -> CheckContext:
    target = Target.parse(url)
    return CheckContext(ScanConfig(targets=[url], rate=0),
                        FakeTransport(lambda u, kw: None),  # type: ignore[arg-type]
                        target, Scope.from_target(target))


def test_the_check_declares_its_identity() -> None:
    assert SubdomainTakeoverCheck.meta.id == "LH-TAKE-001"
    assert SubdomainTakeoverCheck.meta.severity is Severity.MEDIUM


def test_without_a_fixture_the_map_is_empty(monkeypatch) -> None:
    monkeypatch.delenv(FIXTURE_VAR, raising=False)
    assert fixture_map() == {}


def test_a_fixture_file_is_read(monkeypatch, tmp_path) -> None:
    path = tmp_path / "dns.json"
    path.write_text(json.dumps({"a.example": "old.s3.amazonaws.com"}), encoding="utf-8")
    monkeypatch.setenv(FIXTURE_VAR, str(path))
    assert fixture_map() == {"a.example": "old.s3.amazonaws.com"}


def test_an_unreadable_fixture_is_not_fatal(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv(FIXTURE_VAR, str(tmp_path / "absent.json"))
    assert fixture_map() == {}


def test_a_claimable_cname_from_the_fixture_is_reported(monkeypatch, tmp_path) -> None:
    path = tmp_path / "dns.json"
    path.write_text(json.dumps({"shop.example.com": "old.s3.amazonaws.com"}),
                    encoding="utf-8")
    monkeypatch.setenv(FIXTURE_VAR, str(path))
    target = Target.parse("https://shop.example.com")
    findings = run(SubdomainTakeoverCheck().run(ctx_for(), target))
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.FIRM
    assert "s3" in findings[0].title.lower() or "Amazon" in findings[0].title


def test_a_cname_to_an_ordinary_host_is_silent(monkeypatch, tmp_path) -> None:
    path = tmp_path / "dns.json"
    path.write_text(json.dumps({"shop.example.com": "edge.cdn.example"}),
                    encoding="utf-8")
    monkeypatch.setenv(FIXTURE_VAR, str(path))
    target = Target.parse("https://shop.example.com")
    assert run(SubdomainTakeoverCheck().run(ctx_for(), target)) == []


def test_an_ip_target_is_skipped_without_a_fixture(monkeypatch) -> None:
    monkeypatch.delenv(FIXTURE_VAR, raising=False)
    target = Target.parse("http://127.0.0.1:8080")
    assert run(SubdomainTakeoverCheck().run(ctx_for("http://127.0.0.1:8080"), target)) == []


def test_the_resolver_is_injectable(monkeypatch) -> None:
    monkeypatch.delenv(FIXTURE_VAR, raising=False)
    check = SubdomainTakeoverCheck()
    check.resolve = lambda host: "legacy.herokuapp.com"
    target = Target.parse("https://app.example.com")
    findings = run(check.run(ctx_for(), target))
    assert len(findings) == 1
    assert findings[0].meta.get("service")


def test_a_failed_resolution_is_not_a_finding(monkeypatch) -> None:
    monkeypatch.delenv(FIXTURE_VAR, raising=False)
    check = SubdomainTakeoverCheck()

    def boom(host: str) -> str:
        raise OSError("resolver down")

    check.resolve = boom
    target = Target.parse("https://app.example.com")
    assert run(check.run(ctx_for(), target)) == []
