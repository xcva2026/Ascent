"""Exposed Git repository: source code disclosure.

A single readable file is an information leak; a repository is the whole
application, its history, and very often a commit that still contains a
credential. The check therefore counts independent markers:

* two or more (HEAD parses, config parses, reflog readable) -> HIGH, the
  repository is exposed and reconstructable;
* exactly one -> MEDIUM, metadata is leaking but the tree may not be complete.

This check owns .git/ outright: LH-FIL-001 no longer probes those paths, because
one URL reported by two checks at two severities teaches a reader to ignore
both.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

_HEAD = re.compile(r"ref:\s*refs/|^[0-9a-f]{40}\s*$", re.M)
_RELOG = re.compile(r"commit|clone: from", re.I)


@register
class GitRepositoryExposureCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-GIT-001",
        name="Git repository exposed (source code disclosure)",
        severity=Severity.HIGH,
        summary=(
            "The web root serves .git/, so the source tree and its history can be "
            "reconstructed. Secrets that were committed once stay recoverable even "
            "after removal, and the source discloses endpoints the crawler has not "
            "found."
        ),
        remediation=(
            "Deny .git/ at the web server (location ~ /\\.git { deny all; }), deploy "
            "build artefacts instead of the working copy, and rotate any credential "
            "that ever appeared in history."
        ),
        cwe=("CWE-527", "CWE-538"),
        owasp=("A05:2021",),
        tags=("exposure", "git", "source"),
        cost=3,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        root = subject.root
        probes: list[tuple[str, str]] = []
        head = await ctx.get(root + ".git/HEAD", cache=False)
        if _text(head) and _HEAD.search(_text(head)):
            probes.append((".git/HEAD", _text(head)))
        config = await ctx.get(root + ".git/config", cache=False)
        if "[core]" in _text(config):
            probes.append((".git/config", _text(config)))
        if len(probes) >= 2:
            logs = await ctx.get(root + ".git/logs/HEAD", cache=False)
            if _RELOG.search(_text(logs)):
                probes.append((".git/logs/HEAD", _text(logs)))
            return [self._finding(root + ".git/", probes, Severity.HIGH, Confidence.CONFIRMED)]
        if probes:
            return [self._finding(root + probes[0][0], probes, Severity.MEDIUM, Confidence.FIRM)]
        return []

    def _finding(self, url: str, probes: list[tuple[str, str]], severity: Severity,
                 confidence: Confidence) -> Finding:
        label = "repository exposed" if severity is Severity.HIGH else "git metadata exposed"
        return self.finding(
            url=url,
            summary=(
                "Readable git artefacts: " + ", ".join(name for name, _ in probes)
                + ". " + ("The tree and history can be reconstructed."
                          if severity is Severity.HIGH
                          else "One marker is readable; the tree may be incomplete.")
            ),
            severity=severity,
            confidence=confidence,
            evidence=Evidence(
                response="\n---\n".join(text[:200].strip() for _, text in probes),
                matched=tuple(name for name, _ in probes),
                note="markers counted independently: " + label,
            ),
            slot="git:" + str(severity.name.lower()),
            title="Git repository exposed at .git/",
        )


def _text(snapshot) -> str:
    if snapshot is None or snapshot.error or not snapshot.is_text:
        return ""
    return snapshot.text(20_000)


__all__ = ["GitRepositoryExposureCheck"]
