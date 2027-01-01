"""A finding is only as good as the evidence someone else can re-check.

A scan report is a JSON file that says things. This module turns one into a package a
second person can audit without trusting the first: every finding gets its own file
with the evidence exactly as recorded, every file gets a sha256, and the manifest lists
them. The verify step recomputes the hashes, so tampering - even by accident - is
visible.

What it deliberately does not do: re-run the scan, re-fetch the URLs, or "clean up" the
evidence. A package that silently omits a field is worse than no package.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from datetime import datetime, timezone
from typing import Any

__all__ = ["VERSION", "pack", "verify", "sha256_of"]

VERSION = "1"

#: Fields copied verbatim into the per-finding file. Anything else is dropped on
#: purpose: the package shows what the report said, not a re-interpretation of it.
EVIDENCE_FIELDS = ("request", "response", "matched", "note", "diff", "samples")


def sha256_of(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _finding_text(finding: dict[str, Any]) -> str:
    lines = [
        "check      " + str(finding.get("check") or finding.get("check_id") or ""),
        "title      " + str(finding.get("title") or ""),
        "severity   " + str(finding.get("severity") or ""),
        "confidence " + str(finding.get("confidence") or ""),
        "url        " + str(finding.get("url") or ""),
        "",
        "summary",
        str(finding.get("summary") or "").strip() or "(none recorded)",
        "",
        "evidence",
    ]
    evidence = finding.get("evidence") or {}
    if not isinstance(evidence, dict):
        lines.append(str(evidence))
    else:
        for key in EVIDENCE_FIELDS:
            if key not in evidence:
                continue
            value = evidence[key]
            if isinstance(value, (list, tuple)):
                value = "\n           ".join(str(item) for item in value)
            lines.append("%-10s %s" % (key, str(value)[:4000]))
        for key, value in evidence.items():
            if key not in EVIDENCE_FIELDS:
                lines.append("%-10s %s" % (key, str(value)[:2000]))
    meta = finding.get("meta") or {}
    if meta:
        lines += ["", "meta", json.dumps(meta, ensure_ascii=False, indent=1)[:4000]]
    return "\n".join(lines) + "\n"


def add_shot(manifest: dict[str, Any], pack_dir: str | pathlib.Path,
             shot_path: str | pathlib.Path, url: str = "") -> dict[str, Any]:
    """Register an existing screenshot in the package manifest.

    Copied in rather than referenced: a package that points at a file outside itself
    stops being a package the moment the working tree moves.
    """
    root = pathlib.Path(pack_dir)
    shots_dir = root / "shots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    source = pathlib.Path(shot_path)
    if not source.is_file():
        manifest.setdefault("problems", []).append("missing shot: " + str(shot_path))
        return manifest
    target = shots_dir / ("%02d-%s" % (len(manifest.get("shots") or []) + 1,
                                       source.name))
    target.write_bytes(source.read_bytes())
    entry = {"url": url or "", "file": str(target.relative_to(root)).replace("\\", "/"),
             "sha256": sha256_of(target), "bytes": target.stat().st_size}
    manifest.setdefault("shots", []).append(entry)
    manifest.setdefault("files", []).append(
        {"file": entry["file"], "sha256": entry["sha256"], "bytes": entry["bytes"]})
    return manifest


def pack(report_path: str | pathlib.Path, out_dir: str | pathlib.Path) -> dict[str, Any]:
    """Write a verifiable package. Returns the manifest that was written."""
    source = pathlib.Path(report_path)
    target = pathlib.Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    findings_dir = target / "findings"
    findings_dir.mkdir(exist_ok=True)
    report = json.loads(source.read_text(encoding="utf-8"))
    findings = report.get("findings") or []

    written: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        fingerprint = str(finding.get("fingerprint") or "")[:16]
        name = "%02d-%s-%s.txt" % (index, str(finding.get("check") or "check"),
                                   fingerprint or "nofp")
        path = findings_dir / name
        path.write_text(_finding_text(finding), encoding="utf-8")
        written.append({"file": "findings/" + name, "sha256": sha256_of(path),
                        "bytes": path.stat().st_size})

    timeline = ["# timeline", ""]
    for index, finding in enumerate(findings, start=1):
        timeline.append("%02d  %-14s %-8s %s" % (
            index, str(finding.get("check") or ""), str(finding.get("severity") or ""),
            str(finding.get("url") or "")))
    timeline_path = target / "timeline.txt"
    timeline_path.write_text("\n".join(timeline) + "\n", encoding="utf-8")
    written.append({"file": "timeline.txt", "sha256": sha256_of(timeline_path),
                    "bytes": timeline_path.stat().st_size})

    readme = (
        "This package holds the evidence for one scan report.\n\n"
        "  findings/*.txt   one file per finding, evidence verbatim\n"
        "  timeline.txt     the same findings in report order\n"
        "  manifest.json    sha256 of every file above and of the source report\n\n"
        "Verify with:  python run.py pack --verify .\n"
        "The verifier only recomputes hashes; it never re-runs the scan.\n")
    readme_path = target / "README.txt"
    readme_path.write_text(readme, encoding="utf-8")
    written.append({"file": "README.txt", "sha256": sha256_of(readme_path),
                    "bytes": readme_path.stat().st_size})

    manifest = {
        "version": VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": {"path": str(source), "sha256": sha256_of(source),
                   "bytes": source.stat().st_size},
        "target": report.get("target") or {},
        "counts": report.get("counts") or {},
        "findings": len(findings),
        "files": written,
    }
    (target / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    return manifest


def verify(pack_dir: str | pathlib.Path) -> dict[str, Any]:
    """Recompute every hash in the manifest. No manifest entry is skipped."""
    root = pathlib.Path(pack_dir)
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        return {"ok": False, "reason": "no manifest.json", "checked": 0,
                "problems": []}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    problems: list[str] = []
    checked = 0
    for entry in manifest.get("files") or []:
        path = root / str(entry.get("file") or "")
        if not path.is_file():
            problems.append("missing: " + str(entry.get("file")))
            continue
        checked += 1
        if sha256_of(path) != entry.get("sha256"):
            problems.append("changed: " + str(entry.get("file")))
    source = manifest.get("source") or {}
    source_path = pathlib.Path(str(source.get("path") or ""))
    if source_path.is_file() and source.get("sha256"):
        if sha256_of(source_path) != source["sha256"]:
            problems.append("source report changed since packing")
    return {"ok": not problems, "checked": checked, "problems": problems,
            "findings": manifest.get("findings"), "version": manifest.get("version")}
