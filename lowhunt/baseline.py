"""Baseline and expiring ignore rules.

``lowhunt diff`` compares two reports; a baseline is the operational half of the
same idea: record the findings you already accepted, then suppress only those on
later scans so a CI job can fail on *new* regressions.

Every rule carries an expiry. An accepted risk that quietly becomes permanent is
how a baseline turns into a blind spot, so expired rules stop suppressing and
are reported loudly. Nothing is ever deleted from the baseline file implicitly:
``baseline create`` writes a new file, never rewrites an old one by accident.
"""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from lowhunt.compliance import findings_from_report, load_report
from lowhunt.models import Finding, Severity

FORMAT_VERSION = 1


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(moment: dt.datetime | None) -> str:
    return (moment or _now()).astimezone(dt.timezone.utc).isoformat(timespec="seconds")


def _parse_iso(raw: str) -> dt.datetime:
    text = (raw or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        moment = dt.datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"invalid timestamp {raw!r}") from exc
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=dt.timezone.utc)
    return moment.astimezone(dt.timezone.utc)


@dataclass(slots=True)
class IgnoreRule:
    fingerprint: str
    reason: str = "accepted risk"
    created_at: str = ""
    expires_at: str = ""
    check_id: str = ""
    url: str = ""
    severity: str = ""

    def expired(self, now: dt.datetime | None = None) -> bool:
        if not self.expires_at:
            return False
        return _parse_iso(self.expires_at) <= (now or _now())

    def as_dict(self) -> dict[str, Any]:
        return {
            "reason": self.reason,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "check_id": self.check_id,
            "url": self.url,
            "severity": self.severity,
        }

    @classmethod
    def from_dict(cls, fingerprint: str, data: Mapping[str, Any]) -> "IgnoreRule":
        return cls(
            fingerprint=fingerprint,
            reason=str(data.get("reason") or "accepted risk"),
            created_at=str(data.get("created_at") or ""),
            expires_at=str(data.get("expires_at") or ""),
            check_id=str(data.get("check_id") or ""),
            url=str(data.get("url") or ""),
            severity=str(data.get("severity") or ""),
        )


@dataclass(slots=True)
class Baseline:
    version: int = FORMAT_VERSION
    created_at: str = ""
    target: str = ""
    rules: dict[str, IgnoreRule] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "created_at": self.created_at,
            "target": self.target,
            "rules": {fp: rule.as_dict() for fp, rule in sorted(self.rules.items())},
        }

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.as_dict(), fh, indent=2, ensure_ascii=False)
            fh.write("\n")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Baseline":
        if not isinstance(data, Mapping):
            raise ValueError("baseline root must be a JSON object")
        raw_rules = data.get("rules")
        if not isinstance(raw_rules, Mapping):
            raise ValueError("baseline needs a 'rules' object")
        rules = {
            str(fp): IgnoreRule.from_dict(str(fp), rule)
            for fp, rule in raw_rules.items()
            if isinstance(rule, Mapping)
        }
        return cls(
            version=int(data.get("version") or FORMAT_VERSION),
            created_at=str(data.get("created_at") or ""),
            target=str(data.get("target") or ""),
            rules=rules,
        )

    @classmethod
    def load(cls, path: str) -> "Baseline":
        with open(path, "r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        return cls.from_dict(data)


def create_from_findings(
    findings: Iterable[Finding],
    *,
    target: str = "",
    ttl_days: int = 30,
    reason: str = "accepted risk",
    now: dt.datetime | None = None,
) -> Baseline:
    """Freeze the current findings as expiring ignore rules."""
    moment = now or _now()
    expires = _iso(moment + dt.timedelta(days=ttl_days)) if ttl_days > 0 else ""
    baseline = Baseline(created_at=_iso(moment), target=target)
    for finding in findings:
        baseline.rules[finding.fingerprint] = IgnoreRule(
            fingerprint=finding.fingerprint,
            reason=reason,
            created_at=baseline.created_at,
            expires_at=expires,
            check_id=finding.check_id,
            url=finding.url,
            severity=finding.severity.name.lower(),
        )
    return baseline


def partition(
    findings: Iterable[Finding],
    baseline: Baseline,
    *,
    now: dt.datetime | None = None,
) -> tuple[list[Finding], list[Finding], list[IgnoreRule]]:
    """Return ``(active, suppressed, expired_rules)``.

    An expired rule is ignored (its finding becomes active again) and reported
    in ``expired_rules`` so the operator can review or renew it deliberately.
    """
    moment = now or _now()
    active: list[Finding] = []
    suppressed: list[Finding] = []
    expired: list[IgnoreRule] = []
    for finding in findings:
        rule = baseline.rules.get(finding.fingerprint)
        if rule is None:
            active.append(finding)
        elif rule.expired(moment):
            expired.append(rule)
            active.append(finding)
        else:
            suppressed.append(finding)
    return active, suppressed, expired


def apply_to_result(result: Any, baseline: Baseline) -> tuple[list[IgnoreRule], int]:
    """Filter a ScanResult in place; return (expired_rules, suppressed_count)."""
    active, suppressed, expired = partition(result.findings, baseline)
    result.findings = active
    return expired, len(suppressed)


def exceeds(threshold: Severity | None, findings: Iterable[Finding]) -> bool:
    if threshold is None:
        return False
    return any(f.severity.value >= threshold.value for f in findings)


def render_markdown(baseline: Baseline) -> str:
    lines = [
        "# Baseline",
        "",
        f"Created: {baseline.created_at or '-'} · "
        f"Target: {baseline.target or '-'} · "
        f"Rules: {len(baseline.rules)}",
        "",
        "| Fingerprint | Check | Severity | Expires | Reason |",
        "|---|---|---|---|---|",
    ]
    for fp, rule in sorted(baseline.rules.items()):
        lines.append(
            f"| `{fp}` | {rule.check_id or '-'} | {rule.severity or '-'} | "
            f"{rule.expires_at or 'never'} | {rule.reason} |"
        )
    return "\n".join(lines)


def create_from_report(
    report_path: str,
    out_path: str,
    *,
    ttl_days: int = 30,
    reason: str = "accepted risk",
) -> Baseline:
    data = load_report(report_path)
    findings = findings_from_report(data)
    baseline = create_from_findings(
        findings,
        target=str(data.get("target", {}).get("url", "")),
        ttl_days=ttl_days,
        reason=reason,
    )
    baseline.save(out_path)
    return baseline


__all__ = [
    "FORMAT_VERSION",
    "Baseline",
    "IgnoreRule",
    "apply_to_result",
    "create_from_findings",
    "create_from_report",
    "exceeds",
    "partition",
    "render_markdown",
]
