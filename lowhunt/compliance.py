"""Compliance mapping: turn findings into WSTG / CWE / OWASP / remediation views.

The scanner already carries ``cwe``, ``owasp`` and ``remediation`` on every
finding, and its lab is organised by WSTG family. What was missing is the bridge
between a finished report and those frameworks: an auditor who needs "which
WSTG areas did we test, and what did we find in each" had to do it by hand.

Mapping is deliberately conservative and documented: a check's own CWE/OWASP
metadata is authoritative, while the WSTG family comes from its check-id prefix
(the same families the recall gate uses). Unknown prefixes fall back to CONF
rather than being silently dropped.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any, Iterable, Mapping

from lowhunt.models import Finding, Severity

#: WSTG chapter code -> (short label, chapter title)
WSTG_FAMILIES: dict[str, tuple[str, str]] = {
    "INFO": ("WSTG-INFO", "Information Gathering"),
    "CONF": ("WSTG-CONF", "Configuration & Deployment Management"),
    "SESS": ("WSTG-SESS", "Session Management"),
    "ERRH": ("WSTG-ERRH", "Error Handling"),
    "CLNT": ("WSTG-CLNT", "Client-Side"),
    "INPV": ("WSTG-INPV", "Input Validation"),
    "ATHN": ("WSTG-ATHN", "Authentication"),
    "ATHZ": ("WSTG-ATHZ", "Authorization"),
    "BUSL": ("WSTG-BUSL", "Business Logic"),
    "APIT": ("WSTG-APIT", "API Testing"),
    "CRYP": ("WSTG-CRYP", "Weak Cryptography"),
    "EXP": ("WSTG-INFO/CONF", "Exposure Catalogue"),
}

#: Check-id prefix -> WSTG family. Kept as one table so the mapping can be
#: reviewed and extended without touching the check implementations.
PREFIX_TO_FAMILY: dict[str, str] = {
    # configuration & deployment
    "HDR": "CONF", "CAC": "CONF", "COR": "CONF", "MTD": "CONF",
    "HST": "CONF", "MIX": "CONF", "SEC": "CONF", "FIX": "CONF",
    "PROTO": "CONF", "WS": "CONF", "DES": "CONF", "DS": "CONF",
    "ZIP": "CONF", "EXP": "EXP", "DMP": "CONF", "CVE": "CONF",
    "MASS": "CONF", "RPL": "CONF", "NUC": "CONF", "EXPO": "CONF", "AI": "EXP",
    # information gathering
    "INF": "INFO", "DOC": "INFO", "GIT": "INFO", "EML": "INFO",
    "JSC": "INFO", "TAKE": "INFO", "SRI": "INFO", "FRM": "INFO",
    # session management
    "CKI": "SESS", "TOK": "SESS", "ATB": "SESS",
    # client side
    "XSS": "CLNT", "DOMX": "CLNT", "CRL": "CLNT", "SMGL": "CLNT",
    "HPP": "CLNT", "CLT": "CLNT",
    # input validation
    "SQL": "INPV", "LFI": "INPV", "SST": "INPV", "SRF": "INPV",
    "XXE": "INPV", "CMDI": "INPV", "LDAP": "INPV", "NOSQL": "INPV",
    "DESER": "INPV", "XPT": "INPV", "RDR": "INPV", "UPL": "INPV",
    "FIL": "INPV", "IDR": "ATHZ", "CSR": "ATHZ",
    # authentication
    "AUT": "ATHN", "OAU": "ATHN", "ATH": "ATHN",
    # business logic
    "BUSL": "BUSL", "RACE": "BUSL",
    # API
    "GQL": "APIT", "API": "APIT",
    # cryptography
    "TLS": "CRYP",
}

DEFAULT_FAMILY = "CONF"


def family_for_check(check_id: str) -> str:
    """Return the WSTG family code for a check id (never raises)."""
    parts = (check_id or "").split("-")
    if len(parts) >= 2 and parts[1] in PREFIX_TO_FAMILY:
        return PREFIX_TO_FAMILY[parts[1]]
    return DEFAULT_FAMILY


def _severity_label(value: Any) -> str:
    if isinstance(value, Severity):
        return value.name.lower()
    return str(value or "info").lower()


def compliance_summary(
    findings: Iterable[Finding],
    *,
    checks_run: Iterable[str] = (),
) -> dict[str, Any]:
    """Build a compact, framework-oriented view of a scan result."""
    items = list(findings)
    by_family: dict[str, list[Finding]] = defaultdict(list)
    for finding in items:
        by_family[family_for_check(finding.check_id)].append(finding)

    cwe: Counter[str] = Counter()
    owasp: Counter[str] = Counter()
    for finding in items:
        cwe.update(finding.cwe)
        owasp.update(finding.owasp)

    tested = Counter(family_for_check(cid) for cid in checks_run)
    families: list[dict[str, Any]] = []
    for code, (chapter, title) in WSTG_FAMILIES.items():
        hits = by_family.get(code, [])
        counts = Counter(_severity_label(f.severity) for f in hits)
        families.append({
            "family": code,
            "chapter": chapter,
            "title": title,
            "findings": len(hits),
            "by_severity": {k: counts.get(k, 0) for k in
                            ("critical", "high", "medium", "low", "info")},
            "checks_run": tested.get(code, 0),
        })

    with_fix = sum(1 for f in items if (f.remediation or "").strip())
    return {
        "wstg": families,
        "cwe": dict(sorted(cwe.items(), key=lambda kv: (-kv[1], kv[0]))),
        "owasp": dict(sorted(owasp.items(), key=lambda kv: (-kv[1], kv[0]))),
        "remediation_coverage": round(with_fix / len(items), 3) if items else 1.0,
        "total_findings": len(items),
        "controls_tested": len(set(checks_run)),
    }


def findings_from_report(data: Mapping[str, Any]) -> list[Finding]:
    """Reconstruct the compliance-relevant fields from a JSON report dict."""
    out: list[Finding] = []
    for raw in data.get("findings", []) or []:
        if not isinstance(raw, Mapping):
            continue
        severity = Severity.parse(str(raw.get("severity", "info")))
        out.append(Finding(
            check_id=str(raw.get("check") or raw.get("check_id") or ""),
            title=str(raw.get("title", "")),
            severity=severity,
            url=str(raw.get("url", "")),
            summary=str(raw.get("summary", "")),
            remediation=str(raw.get("remediation") or ""),
            cwe=tuple(raw.get("cwe") or ()),
            owasp=tuple(raw.get("owasp") or ()),
            tags=tuple(raw.get("tags") or ()),
        ))
    return out


def load_report(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if not isinstance(data, Mapping):
        raise ValueError("report root must be a JSON object")
    return dict(data)


def render_markdown(summary: Mapping[str, Any]) -> str:
    """Human-readable compliance table."""
    lines = [
        "# Compliance summary",
        "",
        f"Total findings: **{summary['total_findings']}** · "
        f"Controls tested: **{summary['controls_tested']}** · "
        f"Remediation coverage: **{summary['remediation_coverage']:.0%}**",
        "",
        "| WSTG | Area | Findings | Crit | High | Med | Low | Info |",
        "|---|---|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary["wstg"]:
        sev = row["by_severity"]
        lines.append(
            f"| {row['chapter']} | {row['title']} | {row['findings']} | "
            f"{sev['critical']} | {sev['high']} | {sev['medium']} | "
            f"{sev['low']} | {sev['info']} |"
        )
    lines.append("")
    for label, key in (("CWE", "cwe"), ("OWASP", "owasp")):
        entries = summary.get(key) or {}
        lines.append(f"## {label}")
        lines.append("")
        if entries:
            for name, count in list(entries.items())[:20]:
                lines.append(f"- {name}: {count}")
        else:
            lines.append("_No mapped entries._")
        lines.append("")
    return "\n".join(lines)


__all__ = [
    "DEFAULT_FAMILY",
    "PREFIX_TO_FAMILY",
    "WSTG_FAMILIES",
    "compliance_summary",
    "family_for_check",
    "findings_from_report",
    "load_report",
    "render_markdown",
]
