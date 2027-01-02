"""Rebuild a ScanResult from a saved JSON report, then re-render it.

A JSON report is the canonical record: once written it must be enough to produce
every other format again, offline, without touching the target. That is what
`lowhunt report old.json --format html,markdown` uses, and it is also how a
report can be filtered (`--min-confidence`, `--min-proof`) after the fact.

The reload is deliberately strict about types and forgiving about missing keys:
an old report that predates a field still renders, and a finding's original id
is kept so SARIF fingerprints and baseline comparisons do not change.
"""

from __future__ import annotations

import json
from dataclasses import fields
from typing import Any, Mapping

from lowhunt.models import (
    Confidence,
    Evidence,
    Finding,
    ScanResult,
    ScanStats,
    Severity,
    Target,
)
from lowhunt.proof import PROOF_ORDER, classify

_STAT_FIELDS = {item.name for item in fields(ScanStats)}


def _stats(raw: Mapping[str, Any]) -> ScanStats:
    clean = {key: value for key, value in raw.items() if key in _STAT_FIELDS}
    return ScanStats(**clean)


def _evidence(raw: Mapping[str, Any]) -> Evidence:
    return Evidence(
        request=str(raw.get("request") or ""),
        response=str(raw.get("response") or ""),
        note=str(raw.get("note") or ""),
        matched=tuple(str(item) for item in (raw.get("matched") or ())),
    )


def _finding(raw: Mapping[str, Any]) -> Finding:
    name = str(raw.get("confidence") or "firm").upper()
    confidence = Confidence[name] if name in Confidence.__members__ else Confidence.FIRM
    meta = raw.get("meta")
    return Finding(
        check_id=str(raw.get("check") or raw.get("check_id") or ""),
        title=str(raw.get("title") or ""),
        severity=Severity.parse(str(raw.get("severity") or "info")),
        url=str(raw.get("url") or ""),
        summary=str(raw.get("summary") or ""),
        remediation=str(raw.get("remediation") or ""),
        detail=str(raw.get("detail") or ""),
        confidence=confidence,
        cwe=tuple(str(item) for item in (raw.get("cwe") or ())),
        owasp=tuple(str(item) for item in (raw.get("owasp") or ())),
        tags=tuple(str(item) for item in (raw.get("tags") or ())),
        evidence=_evidence(raw.get("evidence") or {}),
        meta=dict(meta) if isinstance(meta, Mapping) else {},
        stable_id=str(raw.get("id") or ""),
    )


def from_mapping(payload: Mapping[str, Any]) -> ScanResult:
    """Turn one report object into a ScanResult."""
    target_raw = payload.get("target") or {}
    target_url = str(target_raw.get("url") or "")
    if not target_url:
        raise ValueError("report has no target.url")
    target = Target.parse(target_url)
    return ScanResult(
        target=target,
        findings=[_finding(item) for item in (payload.get("findings") or ())
                  if isinstance(item, Mapping)],
        stats=_stats(payload.get("stats") or {}),
        errors=[str(item) for item in (payload.get("errors") or ())],
        started_at=str(payload.get("started_at") or ""),
        finished_at=str(payload.get("finished_at") or ""),
        version=str(payload.get("version") or ""),
        auth=dict(payload.get("auth") or {}),
        metrics=dict(payload.get("metrics") or {}),
        tech=tuple(str(item) for item in (payload.get("tech") or ())),
        surface=dict(payload.get("surface") or {}),
        grade=str(payload.get("grade") or ""),
        score=float(payload.get("score") or 0.0),
    )


def load(path: str) -> ScanResult:
    """Read a JSON report file (a single object or a one-element list)."""
    with open(path, "r", encoding="utf-8-sig") as handle:
        data = json.load(handle)
    if isinstance(data, list):
        if not data:
            raise ValueError("report list is empty")
        data = data[0]
    if not isinstance(data, Mapping):
        raise ValueError("report root must be a JSON object")
    return from_mapping(data)


def apply_filters(
    result: ScanResult,
    *,
    min_severity: str | None = None,
    min_confidence: str | None = None,
    min_proof: str | None = None,
) -> ScanResult:
    """Drop findings below the requested floors; the report keeps its identity."""
    kept = list(result.findings)
    if min_severity:
        floor = Severity.parse(min_severity)
        kept = [f for f in kept if f.severity.value >= floor.value]
    if min_confidence:
        name = min_confidence.strip().upper()
        if name not in Confidence.__members__:
            raise ValueError(
                f"unknown min_confidence {min_confidence!r} "
                "(choose from tentative, firm, confirmed)"
            )
        floor_conf = Confidence[name]
        kept = [f for f in kept if f.confidence.value >= floor_conf.value]
    if min_proof:
        try:
            ceiling = PROOF_ORDER.index(_proof(min_proof))
        except ValueError as exc:
            raise ValueError(
                f"unknown min_proof {min_proof!r} "
                "(choose from fingerprint, differential, confirmed)"
            ) from exc
        kept = [f for f in kept if PROOF_ORDER.index(classify(f)) <= ceiling]
    result.findings = kept
    return result


def _proof(value: str):
    from lowhunt.proof import Proof

    return Proof(value.strip().lower())


__all__ = ["apply_filters", "from_mapping", "load"]
