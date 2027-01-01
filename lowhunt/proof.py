"""How much the scanner actually proved - three tiers, one field.

The strength of a finding used to be spread across severity, confidence and a
generator-set string. That is enough for a human reading one row, and not enough for
anything that has to sort, gate or explain:

    confirmed      the response itself proves it: the header is absent, the body holds
                   the file, the arithmetic came back evaluated
    differential   two responses differ in the expected direction, so a coincidence is
                   ruled out, but the exchange alone does not show the effect
    fingerprint    a path plus markers. The imported catalogue rows live here: they
                   prove the interface answers, not that anything is exploitable

A check may declare its own tier through finding.meta["proof"]. The default below is a
documented heuristic, deliberately conservative; wrong classification stays possible,
which is why the tier is a field on the finding and not a verdict in the header.
"""

from __future__ import annotations

import argparse
import json
import pathlib
from enum import Enum


class Proof(str, Enum):
    """Ordered weakest to strongest; comparisons use PROOF_ORDER."""

    CONFIRMED = "confirmed"
    DIFFERENTIAL = "differential"
    FINGERPRINT = "fingerprint"


#: strongest first, so index() is a rank
PROOF_ORDER = (Proof.CONFIRMED, Proof.DIFFERENTIAL, Proof.FINGERPRINT)

#: prefixes whose rows are marker matches by construction
FINGERPRINT_PREFIXES = ("LH-NUC-", "LH-EXP-")


def _confidence_name(finding: object) -> str:
    value = getattr(finding, "confidence", None)
    name = getattr(value, "name", None)
    return str(name or value or "").lower()


def _evidence(finding: object) -> tuple[bool, bool, bool]:
    """Presence of request, response and note in the finding's evidence."""
    evidence = getattr(finding, "evidence", None)
    if evidence is None:
        return False, False, False
    return (
        bool(str(getattr(evidence, "request", "") or "").strip()),
        bool(str(getattr(evidence, "response", "") or "").strip()),
        bool(str(getattr(evidence, "note", "") or "").strip()),
    )


def classify(finding: object) -> Proof:
    """Rank one finding.

    Rule order is part of the contract: a declared tier wins, then the catalogue
    prefixes, then confidence combined with what evidence survived into the report.
    """
    meta = getattr(finding, "meta", None) or {}
    declared = ""
    if isinstance(meta, dict):
        declared = str(meta.get("proof") or "").strip().lower()
    for candidate in PROOF_ORDER:
        if declared == candidate.value:
            return candidate

    check_id = str(getattr(finding, "check_id", "") or "")
    if check_id.startswith(FINGERPRINT_PREFIXES):
        return Proof.FINGERPRINT

    confidence = _confidence_name(finding)
    has_request, has_response, has_note = _evidence(finding)

    if confidence == "confirmed" and (has_response or has_note):
        return Proof.CONFIRMED
    # Any confidence level with a captured response is still an observation: the
    # rule's own hedge does not delete the exchange we kept. FINGERPRINT is for
    # rows that carry neither a response nor a note - and for the catalogue.
    if has_response:
        return Proof.DIFFERENTIAL
    if confidence in ("confirmed", "firm") and has_note:
        return Proof.DIFFERENTIAL
    return Proof.FINGERPRINT


def weakest(proofs: object) -> Proof:
    """The least-proven value in an iterable - what a report header should show."""
    items = [item for item in (proofs or ()) if isinstance(item, Proof)]
    if not items:
        return Proof.FINGERPRINT
    return max(items, key=lambda item: PROOF_ORDER.index(item))


def summarise(findings: object) -> dict:
    """Count findings per tier, plus the weakest tier present."""
    counts = {tier.value: 0 for tier in PROOF_ORDER}
    tiers: list[Proof] = []
    for finding in findings or ():
        tier = classify(finding)
        counts[tier.value] = counts.get(tier.value, 0) + 1
        tiers.append(tier)
    per_check: dict[str, str] = {}
    for finding in findings or ():
        check_id = str(getattr(finding, "check_id", "") or "")
        if not check_id:
            continue
        tier = classify(finding)
        seen = per_check.get(check_id)
        if seen is None or PROOF_ORDER.index(tier) > PROOF_ORDER.index(Proof(seen)):
            per_check[check_id] = tier.value
    return {"total": len(tiers), "counts": counts, "weakest": weakest(tiers).value,
            "per_check": per_check}


def render(summary: dict, limit: int = 0, findings: object = ()) -> str:
    """One line per tier, then optionally the weakest findings."""
    counts = summary.get("counts") or {}
    lines = ["proof - %d finding(s) - weakest %s"
             % (int(summary.get("total") or 0), summary.get("weakest", "?"))]
    for tier in PROOF_ORDER:
        lines.append("  %-12s %d" % (tier.value, int(counts.get(tier.value, 0) or 0)))
    per_check = summary.get("per_check") or {}
    if per_check:
        #: which rules only ever produce fingerprints - the ones a reader should
        #: never quote as proof of a vulnerability, however many they emit
        weak_checks = sorted(per_check.items(),
                             key=lambda item: -PROOF_ORDER.index(Proof(item[1])))[:6]
        lines.append("")
        lines.append("per-check proof (weakest first):")
        for check_id, tier in weak_checks:
            lines.append("  %-14s %s" % (check_id[:14], tier))
    if limit and findings:
        lines.append("")
        lines.append("weakest findings:")
        ordered = sorted(findings, key=lambda item: -PROOF_ORDER.index(classify(item)))
        for finding in ordered[:limit]:
            lines.append("  %-12s %-14s %s"
                         % (classify(finding).value,
                            str(getattr(finding, "check_id", ""))[:14],
                            str(getattr(finding, "summary", ""))[:70]))
    return "\n".join(lines)


class _Evidence:
    """The four evidence fields classify() reads, rebuilt from a saved report."""

    __slots__ = ("request", "response", "note", "matched")

    def __init__(self, row: dict) -> None:
        self.request = str(row.get("request") or "")
        self.response = str(row.get("response") or "")
        self.note = str(row.get("note") or "")
        self.matched = tuple(row.get("matched") or ())


class _Finding:
    """A finding rebuilt from a saved report, enough for classify()."""

    __slots__ = ("check_id", "confidence", "evidence", "meta", "summary")

    def __init__(self, row: dict) -> None:
        self.check_id = str(row.get("check") or "")
        self.summary = str(row.get("summary") or "")
        self.confidence = str(row.get("confidence") or "")
        self.meta = row.get("meta") or {}
        self.evidence = _Evidence(row.get("evidence") or {})


def load(paths: object) -> list:
    """Read saved reports into findings that classify() understands."""
    out: list = []
    for entry in paths or ():
        path = pathlib.Path(entry)
        files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
        for file in files:
            try:
                payload = json.loads(file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for item in payload if isinstance(payload, list) else [payload]:
                if not isinstance(item, dict):
                    continue
                for row in item.get("findings") or ():
                    if isinstance(row, dict) and row.get("check"):
                        out.append(_Finding(row))
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: proof [reports ...] [--limit N] [--json]."""
    parser = argparse.ArgumentParser(
        prog="lowhunt proof",
        description="show how much each finding actually proves",
    )
    parser.add_argument("reports", nargs="*", default=["reports"],
                        help="report files or directories (default: reports)")
    parser.add_argument("--limit", type=int, default=10,
                        help="how many weakest findings to list (0 = none)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    namespace = parser.parse_args(argv)

    findings = load(namespace.reports)
    summary = summarise(findings)
    if namespace.json:
        print(json.dumps(summary, indent=2))
    else:
        print(render(summary, limit=namespace.limit, findings=findings))
    return 0


__all__ = ["PROOF_ORDER", "Proof", "classify", "load", "main", "render", "summarise",
           "weakest"]


if __name__ == "__main__":
    raise SystemExit(main())
