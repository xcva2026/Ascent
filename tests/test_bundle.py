"""C1: the hand-over archive.

A bundle is the artefact most likely to leave the machine, so the tests care
about two things above all: the evidence obeys --no-evidence, and the archive
is readable on disk before it is zipped (so a human can check it first).
"""

from __future__ import annotations

import zipfile

from lowhunt import bundle
from lowhunt.models import Confidence, Evidence, Finding, ScanResult, ScanStats, Severity, Target


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(
        target=Target.parse("https://example.com"),
        findings=list(findings),
        stats=ScanStats(requests=12, pages=3, elapsed_s=1.5),
        started_at="2025-01-01T00:00:00+00:00",
        finished_at="2025-01-01T00:00:02+00:00",
        version="2.5.0-200",
        errors=["deadline reached: remaining checks were not started"],
    )


def _finding(url: str, request: str = "GET / HTTP/1.1") -> Finding:
    return Finding(check_id="LH-FIL-001", title="Sensitive file", severity=Severity.MEDIUM,
                   url=url, summary="exposed", confidence=Confidence.FIRM,
                   evidence=Evidence(request=request, response="APP_KEY=abc"))


def test_bundle_contains_reports_readme_and_evidence(tmp_path):
    archive = bundle.build(_result(_finding("https://example.com/.env")), tmp_path, "run1")
    names = sorted(zipfile.ZipFile(archive).namelist())
    assert "run1/README.txt" in names
    assert "run1/run1.html" in names and "run1/run1.json" in names
    assert any(name.startswith("run1/evidence/") for name in names)


def test_no_evidence_bundle_has_no_evidence_directory(tmp_path):
    archive = bundle.build(_result(_finding("https://example.com/.env")), tmp_path, "run2",
                           include_evidence=False)
    names = zipfile.ZipFile(archive).namelist()
    assert not any("evidence/" in name for name in names)
    payload = zipfile.ZipFile(archive).read("run2/README.txt").decode()
    assert "--no-evidence" in payload


def test_readme_states_target_counts_and_errors(tmp_path):
    archive = bundle.build(_result(_finding("https://example.com/.env")), tmp_path, "run3")
    readme = zipfile.ZipFile(archive).read("run3/README.txt").decode()
    assert "https://example.com" in readme
    assert "medium" in readme.lower()
    assert "deadline reached" in readme


def test_directory_is_readable_before_the_zip_is_used(tmp_path):
    bundle.build(_result(_finding("https://example.com/.env")), tmp_path, "run4")
    assert (tmp_path / "run4" / "README.txt").exists()
    assert (tmp_path / "run4" / "run4.json").exists()


def test_archive_keeps_the_whole_stem_even_with_dots(tmp_path):
    archive = bundle.build(_result(_finding("https://example.com/.env")), tmp_path,
                           "lowhunt-example.com-20250101000000")
    assert archive.endswith("lowhunt-example.com-20250101000000.zip")
    assert zipfile.ZipFile(archive).namelist()


def test_one_evidence_file_per_finding_not_per_url(tmp_path):
    same = [_finding("https://example.com/.env"), _finding("https://example.com/.env")]
    archive = bundle.build(_result(*same), tmp_path, "run5")
    evidence = [n for n in zipfile.ZipFile(archive).namelist() if "evidence/" in n]
    assert len(evidence) == 1
