"""Command line entry point.

    lowhunt scan -u https://example.com
    lowhunt scan -f targets.txt --target-concurrency 4
    lowhunt diff reports/old.json reports/new.json --fail-on-new medium
    lowhunt list-checks | explain LH-COR-001 | init-config

Exit codes: 0 clean, 1 findings at/above the fail threshold, 2 usage or runtime
error, 130 interrupted.
"""

from __future__ import annotations

import sys
from typing import Sequence

from lowhunt.cli.commands import (
    cmd_diff,
    cmd_ports,
    cmd_service,
    cmd_cve,
    cmd_apk,
    cmd_pack,
    cmd_history,
    cmd_doctor,
    cmd_subdomains,
    cmd_shot,
    cmd_footprint,
    cmd_fields,
    cmd_rules,
    cmd_ask,
    cmd_audit,
    cmd_mine,
    cmd_payloads,
    cmd_triage,
    cmd_explain,
    cmd_formats,
    cmd_init,
    cmd_db,
    cmd_kb,
    cmd_list_checks,
    cmd_scan,
    cmd_mcp,
    cmd_compliance,
    cmd_baseline,
    cmd_safety,
    cmd_cbom,
    cmd_report,
    cmd_ui,
)
from lowhunt.cli.parser import DEFAULT_CONFIG_YAML, build_parser


def _cmd_proof(args) -> int:
    from lowhunt.proof import main as proof_main

    argv: list[str] = list(getattr(args, "reports", None) or ["reports"])
    argv += ["--limit", str(getattr(args, "limit", 10))]
    if getattr(args, "json", False):
        argv.append("--json")
    return proof_main(argv)


def _cmd_rulehealth(args) -> int:
    from lowhunt.rulehealth import main as rulehealth_main

    argv: list[str] = list(getattr(args, "reports", None) or ["reports"])
    argv += ["--days", str(getattr(args, "days", 30)),
             "--limit", str(getattr(args, "limit", 20))]
    if getattr(args, "json", False):
        argv.append("--json")
    return rulehealth_main(argv)


def _cmd_desktop(args) -> int:
    """The Electron shell: a GUI process, so the launcher owns the exit code."""
    from lowhunt.desktop import launch

    return launch(electron=getattr(args, "electron", None),
                  port=str(getattr(args, "port", "8808")),
                  no_sandbox=bool(getattr(args, "no_sandbox", False)))
from lowhunt.utils import setup_logging

_HANDLERS = {
    "scan": cmd_scan,
    "mcp": cmd_mcp,
    "compliance": cmd_compliance,
    "baseline": cmd_baseline,
    "safety": cmd_safety,
    "cbom": cmd_cbom,
    "report": cmd_report,
    "list-checks": cmd_list_checks,
    "formats": cmd_formats,
    "kb": cmd_kb,
    "db": cmd_db,
    "explain": cmd_explain,
    "init-config": cmd_init,
    "ports": cmd_ports,
    "service": cmd_service,
    "cve": cmd_cve,
    "apk": cmd_apk,
    "pack": cmd_pack,
    "history": cmd_history,
    "doctor": cmd_doctor,
    "subdomains": cmd_subdomains,
    "shot": cmd_shot,
    "footprint": cmd_footprint,
    "fields": cmd_fields,
    "rules": cmd_rules,
    "diff": cmd_diff,
    "ui": cmd_ui,
    "ask": cmd_ask,
    "audit": cmd_audit,
    "mine": cmd_mine,
    "payloads": cmd_payloads,
    "triage": cmd_triage,
    "desktop": _cmd_desktop,
    "rulehealth": _cmd_rulehealth,
    "proof": _cmd_proof,
}


def main(argv: Sequence[str] | None = None) -> int:
    _force_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0

    setup_logging(getattr(args, "log_level", "info") or "info")

    handler = _HANDLERS.get(args.command)
    if handler is None:  # pragma: no cover
        parser.print_help()
        return 2
    try:
        return handler(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


def _force_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: S110 - not every stream supports reconfigure
            pass


__all__ = ["DEFAULT_CONFIG_YAML", "build_parser", "main"]
