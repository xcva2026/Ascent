"""Database dumps and backups served as static files.

A dump is different from a stray .env: one file can hold every user row. The
check demands the content look like a dump (at least two structural markers and a
statement keyword) so an empty file, a 404 page with a 200, or a file named
backup.sql that is actually a redirect cannot raise a HIGH finding.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

PROBES: tuple[str, ...] = (
    "backup.sql",
    "db.sql",
    "dump.sql",
    "database.sql",
    "data.sql",
    "www.sql",
    "site.dump",
    "backup.dump",
)

MARKERS: tuple[str, ...] = (
    "INSERT INTO",
    "CREATE TABLE",
    "-- MySQL dump",
    "-- PostgreSQL database dump",
    "DROP TABLE IF EXISTS",
    "COPY public.",
)


@register
class DatabaseDumpExposureCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-DMP-001",
        name="Database dump served over HTTP",
        severity=Severity.HIGH,
        summary=(
            "A SQL dump or database backup is downloadable. One request returns the "
            "schema and rows of the application database, including password hashes "
            "and personal data, which turns a configuration mistake into a full data "
            "breach."
        ),
        remediation=(
            "Keep dumps outside the web root, deny *.sql/*.dump at the server, and "
            "treat any dump that was reachable for a while as disclosed: rotate the "
            "credentials it contained and notify per your incident process."
        ),
        cwe=("CWE-530", "CWE-538"),
        owasp=("A01:2021", "A05:2021"),
        tags=("exposure", "database", "backup"),
        cost=9,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        root = subject.root
        for name in PROBES:
            snap = await ctx.get(root + name, cache=False)
            body = _text(snap)
            if not body:
                continue
            hits = [marker for marker in MARKERS if marker.lower() in body.lower()]
            if len(hits) < 2:
                continue
            if snap is not None and snap.status != 200:
                continue
            return [self.finding(
                url=root + name,
                summary=(
                    "The file " + name + " is downloadable and contains SQL dump "
                    "structure (" + ", ".join(hits[:3]) + ")."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render() if snap else "",
                    response=body[:400],
                    matched=tuple(hits[:3]),
                    note="two or more structural markers found in the body",
                ),
                slot="dump:" + name,
                title="Database dump exposed: " + name,
            )]
        return []


def _text(snapshot) -> str:
    if snapshot is None or snapshot.error or not snapshot.is_text:
        return ""
    return snapshot.text(200_000)


__all__ = ["DatabaseDumpExposureCheck"]
