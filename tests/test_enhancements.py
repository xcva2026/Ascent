"""Tests for the compliance, baseline, safety-ladder and CBOM additions.

All four are pure / offline functions wherever possible: a CI job with no
network and no optional packages should still be able to verify the mapping,
expiry rules, intrusiveness ceilings and CBOM posture logic.
"""

from __future__ import annotations

import datetime as dt
import json

import pytest

from lowhunt import baseline as baseline_mod
from lowhunt import cbom as cbom_mod
from lowhunt import compliance as compliance_mod
from lowhunt import safety
from lowhunt.checks.base import CheckMeta
from lowhunt.config import ScanConfig
from lowhunt.models import Finding, Severity
from lowhunt.registry import discover, select


def finding(check_id="LH-COR-001", severity=Severity.MEDIUM, url="http://h/",
            remediation="fix it", cwe=("CWE-942",), owasp=("A01:2021",)):
    return Finding(
        check_id=check_id,
        title="example finding",
        severity=severity,
        url=url,
        summary="something exposed",
        remediation=remediation,
        cwe=cwe,
        owasp=owasp,
    )


# --------------------------------------------------------------------------- #
# compliance
# --------------------------------------------------------------------------- #


class TestCompliance:
    def test_family_mapping_uses_check_prefix(self):
        assert compliance_mod.family_for_check("LH-TLS-001") == "CRYP"
        assert compliance_mod.family_for_check("LH-COR-001") == "CONF"
        assert compliance_mod.family_for_check("LH-GQL-001") == "APIT"
        assert compliance_mod.family_for_check("LH-UNKNOWN-999") == compliance_mod.DEFAULT_FAMILY

    def test_summary_aggregates_wstg_cwe_owasp_and_remediation(self):
        findings = [finding("LH-COR-001"),
                    finding("LH-TLS-001", severity=Severity.HIGH,
                            cwe=("CWE-295",), owasp=("A02:2021",))]
        summary = compliance_mod.compliance_summary(findings, checks_run=["LH-COR-001", "LH-TLS-001"])
        assert summary["total_findings"] == 2
        assert summary["controls_tested"] == 2
        assert summary["remediation_coverage"] == 1.0
        assert summary["cwe"]["CWE-942"] == 1
        assert summary["owasp"]["A01:2021"] == 1
        assert summary["owasp"]["A02:2021"] == 1
        by_code = {row["family"]: row for row in summary["wstg"]}
        assert by_code["CONF"]["findings"] == 1
        assert by_code["CRYP"]["by_severity"]["high"] == 1
        assert by_code["CRYP"]["checks_run"] == 1
        assert len(summary["wstg"]) == 12

    def test_findings_round_trip_through_json_report(self):
        payload = {"findings": [finding().as_dict(include_evidence=False)]}
        restored = compliance_mod.findings_from_report(payload)
        assert len(restored) == 1
        assert restored[0].check_id == "LH-COR-001"
        assert restored[0].cwe == ("CWE-942",)
        assert restored[0].remediation == "fix it"

    def test_render_markdown_contains_chapters(self):
        text = compliance_mod.render_markdown(
            compliance_mod.compliance_summary([finding()], checks_run=["LH-COR-001"])
        )
        assert "WSTG-CONF" in text
        assert "CWE-942" in text
        assert "Remediation coverage" in text


# --------------------------------------------------------------------------- #
# baseline
# --------------------------------------------------------------------------- #


class TestBaseline:
    def test_rules_expire_and_findings_resurface(self):
        start = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
        f = finding()
        base = baseline_mod.create_from_findings([f], ttl_days=30, now=start)
        assert len(base.rules) == 1
        assert base.rules[f.fingerprint].expires_at.startswith("2026-01-31")

        active, suppressed, expired = baseline_mod.partition(
            [f], base, now=start + dt.timedelta(days=5)
        )
        assert not active and len(suppressed) == 1 and not expired

        active, suppressed, expired = baseline_mod.partition(
            [f], base, now=start + dt.timedelta(days=45)
        )
        assert len(active) == 1 and not suppressed and len(expired) == 1

    def test_never_expiring_rule(self):
        f = finding()
        base = baseline_mod.create_from_findings([f], ttl_days=0)
        assert not base.rules[f.fingerprint].expires_at
        active, suppressed, expired = baseline_mod.partition([f], base)
        assert not active and len(suppressed) == 1 and not expired

    def test_save_load_and_new_findings(self, tmp_path):
        old, new = finding("LH-COR-001"), finding("LH-TLS-001")
        base = baseline_mod.create_from_findings([old], ttl_days=7)
        path = tmp_path / "baseline.json"
        base.save(str(path))
        loaded = baseline_mod.Baseline.load(str(path))
        assert loaded.rules == base.rules
        active, suppressed, _ = baseline_mod.partition([old, new], loaded)
        assert [f.check_id for f in active] == ["LH-TLS-001"]
        assert [f.check_id for f in suppressed] == ["LH-COR-001"]

    def test_bad_baseline_is_a_value_error(self):
        with pytest.raises(ValueError):
            baseline_mod.Baseline.from_dict({"rules": []})

    def test_cli_create_and_check(self, tmp_path):
        from lowhunt.cli import main

        report = tmp_path / "report.json"
        base = tmp_path / "baseline.json"
        report.write_text(json.dumps({"target": {"url": "http://h"}, "findings": [
            finding().as_dict(include_evidence=False)]}), encoding="utf-8")
        assert main(["baseline", "create", str(report), "-o", str(base), "--ttl-days", "7"]) == 0
        assert main(["baseline", "check", str(report), "--baseline", str(base)]) == 0
        assert main(["baseline", "list", str(base), "--format", "json"]) == 0


# --------------------------------------------------------------------------- #
# safety ladder
# --------------------------------------------------------------------------- #


class TestSafety:
    def test_aggressive_is_always_dangerous(self):
        meta = CheckMeta(id="LH-XXX-001", name="x", severity=Severity.LOW,
                         summary="s", aggressive=True)
        assert safety.classify_check(meta) == safety.SafetyLevel.DANGEROUS

    def test_passive_and_intrusive_prefixes(self):
        passive = CheckMeta(id="LH-HDR-001", name="x", severity=Severity.INFO, summary="s")
        intrusive = CheckMeta(id="LH-SQL-001", name="x", severity=Severity.HIGH, summary="s")
        assert safety.classify_check(passive) == safety.SafetyLevel.PASSIVE
        assert safety.classify_check(intrusive) == safety.SafetyLevel.INTRUSIVE

    def test_method_gate_by_level(self):
        assert safety.method_allowed("GET", "passive")
        assert not safety.method_allowed("POST", "passive")
        assert safety.method_allowed("POST", "safe")
        assert not safety.method_allowed("DELETE", "safe")
        assert safety.method_allowed("DELETE", "intrusive")
        with pytest.raises(safety.SafetyBlocked):
            safety.assert_method_allowed("DELETE", "passive")

    def test_bad_level_rejected(self):
        with pytest.raises(ValueError):
            safety.SafetyLevel.parse("reckless")
        config = ScanConfig(targets=["http://h"], safety_level="reckless")
        assert any("safety level" in p for p in config.validate())

    def test_registry_select_honours_safety_ceiling(self):
        discover()
        all_checks = select(ScanConfig(targets=["http://h"], safety_level="dangerous"))
        passive = select(ScanConfig(targets=["http://h"], safety_level="passive"))
        assert 0 < len(passive) < len(all_checks)
        assert all(safety.classify_check(c.meta) <= safety.SafetyLevel.PASSIVE for c in passive)

    def test_distribution_sums_to_registry(self):
        metas = discover()
        counts = safety.distribution(metas)
        assert sum(counts.values()) == len(metas)
        assert "WSTG" not in safety.render_report(metas)


# --------------------------------------------------------------------------- #
# CBOM
# --------------------------------------------------------------------------- #


class TestCbom:
    def test_target_parsing(self):
        assert cbom_mod._parse_target("https://example.com:8443/path") == ("example.com", 8443)
        assert cbom_mod._parse_target("example.com") == ("example.com", 443)
        assert cbom_mod._parse_target("127.0.0.1:9443") == ("127.0.0.1", 9443)
        with pytest.raises(ValueError):
            cbom_mod._parse_target("")

    def test_posture_flags_legacy_primitives(self):
        flagged = cbom_mod.posture_facts(
            "TLSv1.0", "RC4-SHA", 40, None, "RSA", 1024, "sha1"
        )
        ids = {w["id"] for w in flagged}
        assert {"CBOM-PROTO-LEGACY", "CBOM-CIPHER-WEAK",
                "CBOM-KEY-SHORT", "CBOM-SIG-WEAK"} <= ids

    def test_posture_clean_modern_tls(self):
        assert cbom_mod.posture_facts(
            "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256, None, "RSA", 2048, "sha256"
        ) == []

    def test_cbom_document_shape(self):
        facts = type("Facts", (), {
            "protocol": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "cipher_bits": 256,
            "certificate_der": b"",
            "verify_error": "",
        })()
        doc = cbom_mod.build_cbom("example.com", 443, facts)
        assert doc["bomFormat"] == "CycloneDX"
        assert doc["specVersion"] == "1.6"
        assert doc["metadata"]["component"]["name"] == "example.com:443"
        assert len(doc["components"]) == 2       # protocol + cipher
        assert doc["posture"]["weaknesses"] == []
        assert "CycloneDX" in cbom_mod.render_markdown(doc)
