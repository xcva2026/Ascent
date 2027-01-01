"""Zip slip: an entry that escapes the extraction directory, read back from outside."""

from __future__ import annotations

import io
import zipfile

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.zipslip import CANDIDATES, ZipSlipCheck, archive
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.scope import Scope

SITE = "https://files.example.com"


def test_the_check_declares_its_identity() -> None:
    assert ZipSlipCheck.meta.id == "LH-ZIP-001"
    assert ZipSlipCheck.meta.severity is Severity.HIGH


def test_the_archive_carries_a_traversal_entry() -> None:
    bundle = zipfile.ZipFile(io.BytesIO(archive("lhzipabc")))
    names = bundle.namelist()
    assert "readme.txt" in names
    assert any(name.startswith("../") for name in names)


def test_the_archive_round_trips_through_latin1() -> None:
    raw = archive("lhzipabc")
    again = raw.decode("latin-1").encode("latin-1")
    assert zipfile.ZipFile(io.BytesIO(again)).namelist() == zipfile.ZipFile(
        io.BytesIO(raw)).namelist()


def scan(handler):
    target = Target.parse(SITE)
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(ZipSlipCheck().run(ctx, target))


def vulnerable(url, kwargs):
    """An extractor that trusts entry names and serves what it wrote."""
    if url.endswith("/unzip"):
        return make_snapshot(url=url, status=200, body="extracted")
    if "/lhzip" in url:
        token = url.rsplit("/", 1)[-1].split(".")[0]
        return make_snapshot(url=url, body=token)
    return make_snapshot(url=url, status=404, body="nope")


def safe(url, kwargs):
    if url.endswith("/unzip"):
        return make_snapshot(url=url, status=400, body="rejected")
    return make_snapshot(url=url, status=404, body="nope")


def test_an_escaped_entry_that_is_served_is_high() -> None:
    findings = scan(vulnerable)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "zip slip" in findings[0].title.lower()


def test_an_extractor_that_rejects_the_archive_is_silent() -> None:
    assert scan(safe) == []


def test_an_endpoint_that_accepts_but_writes_nothing_is_silent() -> None:
    def handler(url, kwargs):
        if url.endswith("/unzip"):
            return make_snapshot(url=url, status=200, body="extracted")
        return make_snapshot(url=url, status=404, body="nope")

    assert scan(handler) == []


def test_every_candidate_is_a_path_with_a_leading_slash() -> None:
    assert all(path.startswith("/") for path in CANDIDATES)
