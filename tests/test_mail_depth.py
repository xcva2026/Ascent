"""Tests for MTA-STS, TLS-RPT and DKIM checks (DNS answers are faked)."""

from __future__ import annotations

import pytest

from lowhunt.checks import mail_depth
from lowhunt.models import Target


def target(host: str = "example.test") -> Target:
    return Target.parse("https://" + host)


def fake_dns(records: dict[str, list[str]]):
    def query(name: str, timeout: float = 1.5):
        return list(records.get(name, []))
    return query


def test_pure_record_matchers():
    assert mail_depth.has_mta_sts(["v=STSv1; id=20260101"])
    assert not mail_depth.has_mta_sts(["v=spf1 -all"])
    assert mail_depth.has_tls_rpt(["v=TLSRPTv1; rua=mailto:t@example.test"])
    assert not mail_depth.has_tls_rpt([])
    assert mail_depth.has_dkim(["v=DKIM1; k=rsa; p=abc"])
    assert mail_depth.has_dkim(["k=rsa; p=abc"])
    assert not mail_depth.has_dkim(["v=spf1 -all"])


@pytest.mark.asyncio
async def test_mta_sts_missing_and_present(monkeypatch):
    monkeypatch.setattr(mail_depth, "query_txt",
                        fake_dns({"example.test": ["v=spf1 -all"]}))
    hits = await mail_depth.MtaStsCheck().run(object(), target())
    assert len(hits) == 1 and hits[0].check_id == "LH-EML-002"

    monkeypatch.setattr(mail_depth, "query_txt", fake_dns({
        "example.test": ["v=spf1 -all"],
        "_mta-sts.example.test": ["v=STSv1; id=1"],
    }))
    assert await mail_depth.MtaStsCheck().run(object(), target()) == []


@pytest.mark.asyncio
async def test_dns_failure_is_not_evidence_of_absence(monkeypatch):
    monkeypatch.setattr(mail_depth, "query_txt", fake_dns({}))
    assert await mail_depth.MtaStsCheck().run(object(), target()) == []
    assert await mail_depth.TlsRptCheck().run(object(), target()) == []
    assert await mail_depth.DkimCheck().run(object(), target()) == []


@pytest.mark.asyncio
async def test_ip_targets_are_skipped(monkeypatch):
    monkeypatch.setattr(mail_depth, "query_txt",
                        fake_dns({"127.0.0.1": ["v=spf1 -all"]}))
    assert await mail_depth.MtaStsCheck().run(object(), Target.parse("http://127.0.0.1")) == []


@pytest.mark.asyncio
async def test_tls_rpt_missing_and_present(monkeypatch):
    monkeypatch.setattr(mail_depth, "query_txt",
                        fake_dns({"example.test": ["v=spf1 -all"]}))
    hits = await mail_depth.TlsRptCheck().run(object(), target())
    assert len(hits) == 1 and hits[0].check_id == "LH-EML-003"

    monkeypatch.setattr(mail_depth, "query_txt", fake_dns({
        "example.test": ["v=spf1 -all"],
        "_smtp._tls.example.test": ["v=TLSRPTv1; rua=mailto:tls@example.test"],
    }))
    assert await mail_depth.TlsRptCheck().run(object(), target()) == []


@pytest.mark.asyncio
async def test_dkim_selector_scan(monkeypatch):
    monkeypatch.setattr(mail_depth, "query_txt",
                        fake_dns({"example.test": ["v=spf1 -all"]}))
    hits = await mail_depth.DkimCheck().run(object(), target())
    assert len(hits) == 1 and hits[0].check_id == "LH-EML-004"
    assert hits[0].confidence.name == "TENTATIVE"

    monkeypatch.setattr(mail_depth, "query_txt", fake_dns({
        "example.test": ["v=spf1 -all"],
        "google._domainkey.example.test": ["v=DKIM1; k=rsa; p=abc"],
    }))
    assert await mail_depth.DkimCheck().run(object(), target()) == []
