import re
from datetime import datetime, timezone
from typing import Iterable
from lowhunt.checks.contract import TargetCheck  # restored import

from lowhunt.checks.base import CheckContext, CheckMeta
from lowhunt.models import (
    Confidence, Evidence, Finding, Severity, Target,
)


class SecurityTxtCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-INF-008",
        name="No vulnerability disclosure channel (security.txt)",
        severity=Severity.INFO,
        summary=(
            "`/.well-known/security.txt` is absent or lacks a `Contact:` line, so "
            "researchers have no sanctioned channel. Findings then arrive as public "
            "tweets or not at all."
        ),
        remediation=(
            "Publish `/.well-known/security.txt` with at least `Contact:`, "
            "`Expires:`, and a `Policy:` URL. Rotate `Expires` annually."
        ),
        cwe=(),
        tags=("governance",),
        cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        snap = await ctx.get(ctx.url("/.well-known/security.txt"), cache=False)
        if snap is None or snap.error:
            # "Could not fetch" is not "does not exist". Reporting absence from a
            # failed request is how a scanner ends up lying about an unreachable
            # or filtered host.
            return []
        url = ctx.url("/.well-known/security.txt")
        text = snap.text(20_000)
        if snap.status != 200 or "Contact:" not in text:
            return [self.finding(
                url=url,
                summary="No usable security.txt contact is published.",
                confidence=Confidence.FIRM,
                evidence=Evidence(response=snap.render_response(250)),
                slot="no-security-txt",
            )]

        # RFC 9116: an expired file is treated as absent by every consumer, and a
        # missing or unreadable Expires makes the file's lifetime unknowable.
        # Reporting all three as "fine" is how a stale contact address survives
        # for years while researchers get no answer.
        expires = _field(text, "Expires")
        if not expires:
            summary = (
                "security.txt has no Expires field, which RFC 9116 requires; "
                "consumers may ignore the file."
            )
            slot = "security-txt-no-expires"
        else:
            parsed = _parse_timestamp(expires)
            if parsed is None:
                summary = (
                    "security.txt has an unparsable Expires field (" + expires[:40]
                    + "), so its validity cannot be established."
                )
                slot = "security-txt-unparsable-expires"
            elif parsed < datetime.now(timezone.utc):
                summary = (
                    "security.txt Expires is in the past (" + expires[:40]
                    + "); RFC 9116 consumers ignore an expired file."
                )
                slot = "security-txt-expired"
            else:
                return []
        return [self.finding(
            url=url,
            summary=summary,
            confidence=Confidence.FIRM,
            evidence=Evidence(response=snap.render_response(250)),
            slot=slot,
        )]


def _field(text: str, name: str) -> str:
    """First value of a security.txt field, case-insensitively."""
    pattern = re.compile(r"^" + re.escape(name) + r"\s*:\s*(.+)$", re.I | re.M)
    match = pattern.search(text)
    return match.group(1).strip() if match else ""


def _parse_timestamp(value: str) -> datetime | None:
    """RFC 9116 uses ISO 8601 with a mandatory zone; 'soon' is not a date."""
    raw = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed
