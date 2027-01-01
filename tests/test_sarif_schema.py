"""The SARIF we emit must validate against the official 2.1.0 JSON Schema.

The schema is vendored in tests/data/sarif-schema-2.1.0.json (copied verbatim
from the oasis-tcs/sarif-spec repository) so the check runs offline and cannot
drift with a network hiccup. GitHub's code-scanning uploader rejects a document
that violates it, and the rejection arrives long after the scan, which is the
worst possible time to learn about a schema error.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from lowhunt.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity, Target
from lowhunt.report import SarifReporter

SCHEMA_PATH = pathlib.Path(__file__).parent / "data" / "sarif-schema-2.1.0.json"


@pytest.fixture(scope="module")
def schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _result(findings: list[Finding] | None = None) -> ScanResult:
    target = Target.parse("https://example.com")
    if findings is None:
        findings = [
            Finding(
                check_id="LH-HDR-003",
                title="Missing Content-Security-Policy",
                severity=Severity.LOW,
                url="https://example.com",
                summary="No CSP header.",
                remediation="Add a CSP.",
                cwe=("CWE-693",),
                owasp=("A05:2021",),
                tags=("headers",),
                evidence=Evidence(request="GET / HTTP/1.1", response="HTTP/1.1 200 OK"),
            ),
            Finding(
                check_id="LH-COR-001",
                title="CORS trusts an arbitrary origin",
                severity=Severity.MEDIUM,
                url="https://example.com/api",
                summary="ACAO reflected with credentials.",
                confidence=Confidence.CONFIRMED,
                cwe=("CWE-942",),
            ),
        ]
    return ScanResult(
        target=target,
        findings=findings,
        stats=ScanStats(requests=12, pages=2, elapsed_s=0.9),
        started_at="2026-01-01T00:00:00+00:00",
        finished_at="2026-01-01T00:00:01+00:00",
        version="1.0.0",
    )


def test_sarif_validates_against_official_schema(schema):
    jsonschema = pytest.importorskip("jsonschema")
    payload = json.loads(SarifReporter().render(_result()))
    jsonschema.validate(instance=payload, schema=schema)


def test_sarif_validates_when_result_is_empty(schema):
    jsonschema = pytest.importorskip("jsonschema")
    payload = json.loads(SarifReporter().render(_result(findings=[])))
    jsonschema.validate(instance=payload, schema=schema)


def test_sarif_validates_with_check_errors(schema):
    jsonschema = pytest.importorskip("jsonschema")
    result = _result()
    result.errors = ["LH-TLS-001 failed: SSLError: handshake timeout"]
    payload = json.loads(SarifReporter().render(result))
    jsonschema.validate(instance=payload, schema=schema)


def test_every_rule_index_is_in_range(schema):
    payload = json.loads(SarifReporter().render(_result()))
    run = payload["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for item in run["results"]:
        assert 0 <= item["ruleIndex"] < len(rules)
        assert rules[item["ruleIndex"]]["id"] == item["ruleId"]
