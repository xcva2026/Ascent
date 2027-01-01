"""Evidence redaction: a scan report must not become a second leak."""

from __future__ import annotations

import json

import pytest

from lowhunt import redact
from lowhunt.models import Evidence, Finding, Severity


@pytest.fixture(autouse=True)
def _reset():
    redact.set_enabled(True)
    yield
    redact.set_enabled(True)


# --------------------------------------------------------------------------- #
# masking rules
# --------------------------------------------------------------------------- #


def test_password_assignment_is_masked():
    out = redact.mask("DB_PASSWORD=hunter2")
    assert "hunter2" not in out
    assert out.startswith("DB_PASSWORD=hunt")


def test_json_token_is_replaced_whole():
    payload = json.dumps({"access_token": "abcdef1234567890xyz"})
    out = redact.mask(payload)
    assert "abcdef1234567890xyz" not in out


def test_jwt_is_redacted_entirely():
    token = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl"
    out = redact.mask(f"token is {token} here")
    assert token not in out
    assert "[jwt redacted]" in out


def test_authorization_header_is_masked():
    out = redact.mask("Authorization: Bearer abcdef1234567890")
    assert "abcdef1234567890" not in out
    assert "Authorization: Bearer" in out


def test_session_cookie_is_masked():
    out = redact.mask("Cookie: sid=abc123def456; theme=dark")
    assert "abc123def456" not in out
    assert "theme=dark" in out      # non-session cookies stay readable


def test_aws_key_is_masked():
    out = redact.mask("AKIAIOSFODNN7EXAMPLE")
    assert "AKIAIOSFODNN7EXAMPLE" not in out


def test_private_key_block_is_replaced():
    block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    out = redact.mask(block)
    assert "MIIEow" not in out
    assert "private key redacted" in out


def test_benign_text_is_untouched():
    text = "The quick brown fox jumps over the lazy dog."
    assert redact.mask(text) == text


def test_already_masked_values_are_not_double_masked():
    assert redact.mask("api_key=****") == "api_key=****"


def test_placeholder_values_are_left_alone():
    assert redact.mask("api_key=<redacted>") == "api_key=<redacted>"


# --------------------------------------------------------------------------- #
# wiring into Evidence
# --------------------------------------------------------------------------- #


def test_evidence_render_masks_by_default():
    finding = Finding(
        check_id="LH-FIL-001",
        title=".env exposed",
        severity=Severity.MEDIUM,
        url="https://example.com/.env",
        summary="s",
        evidence=Evidence(response="APP_KEY=base64:Zm9v\nDB_PASSWORD=hunter2\n"),
    )
    rendered = finding.evidence.render()
    assert "hunter2" not in rendered
    assert "DB_PASSWORD" in rendered          # the key stays, for triage


def test_evidence_as_dict_masks_by_default():
    evidence = Evidence(
        request="GET / HTTP/1.1\nCookie: sid=abc123def456",
        matched=("Authorization: Bearer secrettoken123",),
    )
    payload = evidence.as_dict()
    assert "abc123def456" not in json.dumps(payload)
    assert "secrettoken123" not in json.dumps(payload)


def test_full_evidence_keeps_raw_values():
    redact.set_enabled(False)
    evidence = Evidence(response="DB_PASSWORD=hunter2")
    assert "hunter2" in evidence.render()
    assert "hunter2" in evidence.as_dict()["response"]


def test_scan_result_json_masks_evidence():
    from lowhunt.models import ScanResult, Target

    result = ScanResult(
        target=Target.parse("https://example.com"),
        findings=[Finding(
            check_id="LH-FIL-001",
            title="t",
            severity=Severity.MEDIUM,
            url="https://example.com/.env",
            summary="s",
            evidence=Evidence(response="DB_PASSWORD=hunter2"),
        )],
    )
    assert "hunter2" not in result.to_json()
