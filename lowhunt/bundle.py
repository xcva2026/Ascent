"""One archive to hand over (C1).

A scan produces four documents in four syntaxes plus the evidence that backs
them. Handing that to a colleague - or to a ticket system - meant picking files
out of a directory and hoping nothing was missed. A bundle is the whole thing:
reports, one evidence file per finding, and a README that says what the run was.

Two rules:

* evidence respects --no-evidence. A bundle is the most likely artefact to leave
  the machine, so it must not be the one that carries raw credentials;
* the zip is built from a directory, not from memory, so the same tree can be
  read (or diffed) before it is shipped.
"""

from __future__ import annotations

import pathlib
import zipfile

from lowhunt.models import ScanResult
from lowhunt.report import write_all
from lowhunt.utils import ensure_dir

DEFAULT_FORMATS = ("html", "json", "sarif", "markdown")


def _readme(result: ScanResult, files: list[str], include_evidence: bool) -> str:
    counts = result.counts()
    lines = [
        "lowhunt bundle",
        "=" * 13,
        "",
        f"target      {result.target.url}",
        f"lowhunt     {result.version}",
        f"window      {result.started_at} -> {result.finished_at}",
        f"requests    {result.stats.requests}  pages {result.stats.pages}",
        f"grade       {result.grade}  score {result.score}",
    ]
    if result.tech:
        lines.append(f"tech        {', '.join(sorted(result.tech))}")
    lines.extend(["", "findings"])
    for severity, count in sorted(counts.items()):
        lines.append(f"  {severity:<9} {count}")
    lines.extend(["", "files"])
    lines.extend(f"  {name}" for name in sorted(files))
    lines.append("")
    if include_evidence:
        lines.append("Evidence files hold the request/response excerpt behind each")
        lines.append("finding; secrets in them were masked by the scanner.")
    else:
        lines.append("Evidence was excluded (--no-evidence): the archive carries")
        lines.append("conclusions only.")
    if result.errors:
        lines.extend(["", "errors"])
        lines.extend(f"  {message}" for message in result.errors)
    lines.append("")
    return "\n".join(lines)


def build(
    result: ScanResult,
    directory: str | pathlib.Path,
    stem: str,
    *,
    formats: tuple[str, ...] = DEFAULT_FORMATS,
    include_evidence: bool = True,
) -> str:
    """Write the bundle directory and zip it; returns the zip path."""
    root = pathlib.Path(ensure_dir(str(directory))) / stem
    root.mkdir(parents=True, exist_ok=True)

    written = write_all(result, list(formats), str(root), stem,
                        include_evidence=include_evidence)
    names = [pathlib.Path(path).name for path in written]

    if include_evidence:
        evidence_dir = root / "evidence"
        evidence_dir.mkdir(exist_ok=True)
        seen: set[str] = set()
        for finding in result.sorted_findings():
            if finding.fingerprint in seen:
                continue
            seen.add(finding.fingerprint)
            body = finding.evidence.render() or finding.summary
            name = f"{finding.fingerprint}-{finding.check_id}.http"
            (evidence_dir / name).write_text(body + "\n", encoding="utf-8")
            names.append("evidence/" + name)

    (root / "README.txt").write_text(_readme(result, names, include_evidence),
                                     encoding="utf-8")
    names.append("README.txt")

    # with_suffix would eat ".1-20261128060349" - the stem can contain dots, so the
    # extension is appended rather than substituted.
    archive = root.parent / (root.name + ".zip")
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        for name in sorted(set(names)):
            bundle.write(root / name, arcname=f"{stem}/{name}")
    return str(archive)


__all__ = ["build", "DEFAULT_FORMATS"]