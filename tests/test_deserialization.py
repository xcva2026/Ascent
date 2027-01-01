"""Deserialisation sinks: the parser raise is the evidence."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.deserialization import (
    DESER_ERRORS,
    PAYLOADS,
    DeserializationSinkCheck,
    signature,
)
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://app.example.com"
ERROR = "<b>Notice</b>: unserialize(): Error at offset 0 of 22 bytes"


def test_the_check_declares_its_identity() -> None:
    assert DeserializationSinkCheck.meta.id == "LH-DESER-001"
    assert DeserializationSinkCheck.meta.severity is Severity.HIGH


def test_the_signature_table_is_narrow() -> None:
    assert signature("Notice: unserialize(): Error") is not None
    assert signature("java.io.InvalidClassException: local class incompatible") is not None
    assert signature("UnpicklingError: invalid load key") is not None
    assert signature("<html><body>nothing serialized here</body></html>") is None


def test_the_error_table_has_no_duplicate_labels() -> None:
    labels = [label for label, _ in DESER_ERRORS]
    assert len(labels) == len(set(labels))


def test_every_payload_is_non_empty_and_distinct() -> None:
    payloads = [payload for _, payload in PAYLOADS]
    assert all(payloads)
    assert len(set(payloads)) == len(payloads)


def scan(body: str, handler):
    target = Target.parse(SITE)
    url = SITE + "/import?data=1"
    snapshot = make_snapshot(url=url, body=body,
                             headers={"Content-Type": "text/html; charset=utf-8"})
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(DeserializationSinkCheck().run(
        ctx, Observation(url=url, snapshot=snapshot)))


def test_a_parser_error_after_the_payload_is_high() -> None:
    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("data") or [""])[0]
        if value.startswith(("O:", "a:", "s:")) or "\xac\xed" in value:
            return make_snapshot(url=url, status=500, body=ERROR,
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="<html><body>ok</body></html>",
                             headers={"Content-Type": "text/html"})

    findings = scan("<html><body>ok</body></html>", handler)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "data" in findings[0].title


def test_a_baseline_that_already_shows_the_error_is_not_evidence() -> None:
    findings = scan(ERROR, lambda url, kw: make_snapshot(url=url, status=500, body=ERROR))
    assert findings == []


def test_a_sink_that_ignores_the_payload_reports_nothing() -> None:
    findings = scan(
        "<html><body>ok</body></html>",
        lambda url, kw: make_snapshot(url=url, body="<html><body>ok</body></html>",
                                      headers={"Content-Type": "text/html"}),
    )
    assert findings == []
