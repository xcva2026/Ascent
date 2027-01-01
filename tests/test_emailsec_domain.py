"""SPF/DMARC are published on the organisational domain, and an empty answer is not absence.

A real scan of https://www.cloudflare.com produced "No SPF record at www.cloudflare.com".
The statement was literally true and practically wrong: SPF lives on the apex, and the
check queried the host. The same run also showed the other half of the trap - a TXT
answer that comes back empty (truncated lookup) must not be read as "no record".
"""

from __future__ import annotations

from conftest import FakeTransport, run

from lowhunt.checks import emailsec
from lowhunt.checks.base import CheckContext
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope


def _ctx(host: str) -> CheckContext:
    target = Target.parse("https://" + host + "/")
    config = ScanConfig(targets=[target.url], rate=0)
    return CheckContext(config, FakeTransport(lambda url, kw: None), target,
                        Scope.from_target(target))


def _check(monkeypatch, table: dict[str, list[str]]) -> list:
    seen: list[str] = []

    def fake_query(name, timeout=1.5):
        seen.append(name)
        return table.get(name, [])

    monkeypatch.setattr(emailsec, "query_txt", fake_query)
    ctx = _ctx("www.example.com")
    findings = run(emailsec.EmailAuthenticationCheck().run(ctx, ctx.target))
    return findings, seen


def test_the_apex_is_queried_not_the_host(monkeypatch):
    findings, seen = _check(monkeypatch, {
        "example.com": ["v=spf1 include:_spf.example.com -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
    })
    assert "example.com" in seen and "www.example.com" not in seen
    assert "_dmarc.example.com" in seen
    assert findings == []


def test_an_empty_txt_answer_is_not_reported_as_missing_spf(monkeypatch):
    findings, _ = _check(monkeypatch, {
        "_dmarc.example.com": ["v=DMARC1; p=none"],
    })
    slots = {f.check_id + ":" + f.meta["slot"] for f in findings}
    assert not any("spf-missing" in s for s in slots)


def test_records_without_spf_do_report_missing_spf(monkeypatch):
    findings, _ = _check(monkeypatch, {
        "example.com": ["google-site-verification=abc"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
    })
    assert any("spf-missing" in f.meta["slot"] for f in findings)
    assert any("example.com" in f.summary for f in findings)