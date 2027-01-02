"""Argument parser and the starter configuration template."""

from __future__ import annotations

import argparse

from lowhunt import __version__
from lowhunt.report import available

DEFAULT_CONFIG_YAML = """\
# lowhunt configuration
targets: []

scan:
  concurrency: 10          # parallel sockets within one target
  rate: 15                 # global requests per second (0 = unlimited)
  timeout: 15
  retries: 2
  max_requests: 3000       # hard budget per target
  cache_bytes: 134217728   # response cache ceiling (bytes)
  recover_after: 40        # clean responses before lifting a rate penalty

crawl:
  max_pages: 80
  max_depth: 3
  respect_robots: true
  crawl_subdomains: true
  include_static: false
  exclude_patterns: []
  # exclude_patterns:
  #   - "/logout"
  #   - "/delete"

checks:
  # enable: [LH-HDR-001]    # empty = every default check
  disable: []
  min_severity: info       # info | low | medium | high
  tags: []
  aggressive: false        # required for state-changing probes

output:
  dir: reports
  formats: [console, json, sarif, markdown, html]
  include_evidence: true
"""



def _add_kb(sub) -> None:
    """lowhunt kb - inspect and regenerate the knowledge base."""
    kb = sub.add_parser("kb", help="inspect or regenerate the knowledge base")
    kb.add_argument("action", nargs="?", default="stats",
                    choices=("stats", "verify", "fetch", "paths"),
                    help="stats (default), verify, fetch, paths")
    kb.add_argument("--only", default="",
                    help="fetch: comma separated subset (tech,cve,payloads,dicts,...)")
    kb.add_argument("--refresh", action="store_true", help="fetch: re-download sources")
    kb.add_argument("--json", action="store_true", help="machine readable output")



def _add_db(sub) -> None:
    """lowhunt db - the asset store."""
    db = sub.add_parser("db", help="query the asset store (reports/lowhunt.db)")
    db.add_argument("action", nargs="?", default="stats",
                    choices=("stats", "import", "top", "search", "mark", "similar",
                             "path"),
                    help="stats (default), import, top, search, mark, path")
    db.add_argument("target", nargs="*", default=[],
                    help="import: files or directories; search: the query; mark: the fingerprint")
    db.add_argument("--status", default="open",
                    choices=("open", "fixed", "accepted", "false_positive", "wontfix"),
                    help="mark: the new status")
    db.add_argument("--note", default="", help="mark: why")
    db.add_argument("--limit", type=int, default=20)
    db.add_argument("--store", default="", help="path to the sqlite file")
    db.add_argument("--json", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lowhunt",
        description="Async scanner for low/medium severity web findings.",
        epilog="Exit codes: 0 clean, 1 findings >= --fail-on, 2 error.",
    )
    parser.add_argument("--version", action="version", version=f"lowhunt {__version__}")
    sub = parser.add_subparsers(dest="command")

    _add_scan(sub, parser)
    sub.add_parser("list-checks", help="list every registered check")
    sub.add_parser("formats", help="list report formats")
    _add_kb(sub)
    _add_db(sub)
    _add_diff(sub)
    _add_explain(sub)
    _add_init(sub)
    _add_proof(sub)
    _add_rulehealth(sub)
    _add_desktop(sub)
    _add_ui(sub)
    _add_mcp(sub)
    _add_compliance(sub)
    _add_baseline(sub)
    _add_safety(sub)
    _add_cbom(sub)
    _add_report(sub)
    return parser


# --------------------------------------------------------------------------- #
# subcommand definitions
# --------------------------------------------------------------------------- #


def _add_scan(sub, parser: argparse.ArgumentParser) -> None:
    scan = sub.add_parser("scan", help="scan one or more targets")
    scan.add_argument("-u", "--url", action="append", default=[], metavar="URL",
                      help="target URL (repeatable)")
    scan.add_argument("--lang", default="en", choices=["en", "zh", "ja"],
                      help="check names and labels language for the console output")
    scan.add_argument("--profile", default=None, choices=["quick", "standard", "full"],
                      help="quick = hand-written checks only (156); standard = plus the "
                           "catalogue rows whose markers look like data (386); "
                           "full = everything (8384, default)")
    scan.add_argument("--transport", default=None, choices=["py", "go"],
                      help="py = httpx in-process (default); go = external sidecar "
                           "(needs LOWHUNT_GOTP or lowhunt-gotp on PATH)")
    scan.add_argument("-f", "--targets-file", metavar="FILE",
                      help="file with one target per line")
    scan.add_argument("-c", "--config", metavar="YAML", help="YAML configuration file")
    scan.add_argument("--findings-jsonl", default=None, metavar="PATH",
                      help="mirror findings to a JSONL file as they arrive")
    scan.add_argument("--har", default=None, metavar="PATH",
                      help="write every exchange as HAR 1.2 for DevTools replay")
    scan.add_argument("--rotate-identity", action="store_true",
                      help="pick one consistent browser identity per target")
    scan.add_argument("--http2", action="store_true",
                      help="negotiate HTTP/2 (needs the h2 package; off by default)")
    scan.add_argument("--proxy-pool", default="", metavar="SPEC",
                      help="proxies as a comma list or a file (one per line); one is "
                           "picked per target")
    scan.add_argument("--proxy-cooldown", type=float, default=300.0)
    scan.add_argument("--port-scan", action="store_true",
                      help="probe TCP ports first and crawl every web port found")
    scan.add_argument("--port-list", default="", metavar="SPEC",
                      help="22,80,8000-8010 (default: a curated web-facing set)")
    scan.add_argument("--port-timeout", type=float, default=1.5)
    scan.add_argument("--feedback-db", default=None, metavar="PATH",
                      help="findings store to read earlier human decisions from "
                           "(db import / db mark first)")
    scan.add_argument("--cache-db", default=None, metavar="PATH",
                      help="reuse responses across runs from this SQLite file "
                           "(needs --cache-ttl to take effect)")
    scan.add_argument("--cache-ttl", type=float, default=0.0, metavar="SECONDS",
                      help="how long a cached response stays usable (default 0 = off)")
    scan.add_argument("--check-config", action="store_true",
                      help="validate targets/auth/formats and exit before sending "
                           "anything (exit 2 on a problem)")
    scan.add_argument("-o", "--output", metavar="DIR", default=None,
                      help="report directory (default: reports/)")
    scan.add_argument("--format", default=None,
                      help=f"comma separated output formats ({', '.join(available())})")
    scan.add_argument("--min-severity", default=None,
                      choices=["info", "low", "medium", "high", "critical"],
                      help="lowest severity to report")
    scan.add_argument("--min-confidence", default=None,
                      choices=["tentative", "firm", "confirmed"],
                      help="lowest confidence to keep (default: tentative)")
    scan.add_argument("--min-proof", default=None,
                      choices=["fingerprint", "differential", "confirmed"],
                      help="weakest proof tier to keep (default: fingerprint)")
    scan.add_argument("--check", action="append", default=[], metavar="ID",
                      help="run only this check (repeatable)")
    scan.add_argument("--skip", action="append", default=[], metavar="ID",
                      help="skip this check or tag (repeatable)")
    scan.add_argument("--tags", default=None, metavar="LIST",
                      help="only run checks carrying one of these tags")
    scan.add_argument("--aggressive", action="store_true",
                      help="allow state-changing probes (PUT/DELETE)")
    scan.add_argument("--safety-level", default=None,
                      choices=["passive", "safe", "intrusive", "dangerous"],
                      help="cap how intrusive checks may be (default: dangerous; "
                           "use passive/safe on production)")
    scan.add_argument("--timing", action="store_true",
                      help="time-based blind injection probes (slow: each waits out "
                           "a deliberate delay)")
    scan.add_argument("--concurrency", type=int, default=None,
                      help="parallel sockets within one target")
    scan.add_argument("--autoscale", action="store_true",
                      help="let target concurrency follow 429/503 pushback (E5)")
    scan.add_argument("--target-concurrency", type=int, default=None, metavar="N",
                      help="scan N targets at once (default 1; raise it for large estates)")
    scan.add_argument("--rate", type=float, default=None, metavar="RPS")
    scan.add_argument("--timeout", type=float, default=None)
    scan.add_argument("--max-pages", type=int, default=None)
    scan.add_argument("--max-depth", type=int, default=None)
    scan.add_argument("--max-requests", type=int, default=None)
    scan.add_argument("--deadline", type=float, default=None, metavar="SECONDS",
                      help="wall-clock budget; expiry stops new work and says what it skipped")
    scan.add_argument("--log-json", action="store_true",
                      help="emit one JSON object per log line")
    scan.add_argument("--resume", action="store_true",
                      help="skip checks already completed for this host (see --state-dir)")
    scan.add_argument("--state-dir", default=None, metavar="DIR",
                      help="where resume state lives (default: reports/.state)")
    scan.add_argument("--render", action="store_true",
                      help="render pages in a headless browser before parsing "
                           "(single-page apps; costs 1-2s per page)")
    scan.add_argument("--render-max", type=int, default=None, metavar="N",
                      help="how many pages per target to render (default: 20)")
    scan.add_argument("--render-browser", default=None, metavar="PATH",
                      help="browser binary to use (default: find Edge or Chrome)")
    scan.add_argument("--render-concurrency", type=int, default=None, metavar="N",
                      help="how many browsers at once, process-wide (default: 2)")
    scan.add_argument("--bundle", action="store_true",
                      help="also pack reports + evidence into one zip for hand-over")
    scan.add_argument("--compliance", action="store_true",
                      help="also write a WSTG / CWE / OWASP compliance summary sidecar")
    scan.add_argument("--baseline", default=None, metavar="FILE",
                      help="suppress findings already listed in an expiring baseline "
                           "(expired rules stop suppressing and are reported)")
    scan.add_argument("-H", "--header", action="append", default=[], metavar="K:V",
                      help="extra request header (repeatable)")
    scan.add_argument("--cookie", action="append", default=[], metavar="K=V",
                      help="cookie to send (repeatable)")
    scan.add_argument("--proxy", default=None, metavar="URL")
    scan.add_argument("--insecure", action="store_true",
                      help="do not verify TLS certificates (the default; use it to "
                           "override a YAML config that enabled --verify-tls)")
    scan.add_argument("--verify-tls", action="store_true",
                      help="verify TLS certificates (off by default so self-signed "
                           "targets are scannable)")
    scan.add_argument("--exclude", action="append", default=[], metavar="REGEX",
                      help="skip URLs matching this pattern (repeatable)")
    scan.add_argument("--extra-host", action="append", default=[], metavar="HOST",
                      help="additional in-scope host (repeatable)")
    scan.add_argument("--ai-plan", action="store_true",
                      help="let a local model order the target checks from the crawl "
                           "(same checks, different order)")
    scan.add_argument("--ai-payloads", action="store_true",
                      help="pick injection payloads from the detected stack instead of "
                           "sending the whole table")
    scan.add_argument("--brute", type=int, default=0, metavar="N",
                      help="also probe N paths from the shipped directory "
                           "wordlist (0 = off)")
    scan.add_argument("--no-catalogue-gate", action="store_true",
                      help="probe every imported catalogue row, even when the "
                           "detected stack does not name its product")
    scan.add_argument("--no-robots", action="store_true",
                      help="ignore robots.txt (only on targets you own)")
    scan.add_argument("--no-subdomains", action="store_true",
                      help="stay on the exact host")
    scan.add_argument("--no-evidence", action="store_true",
                      help="omit request/response excerpts from reports")
    scan.add_argument("--show-evidence", action="store_true",
                      help="print evidence blocks to the console")
    scan.add_argument("--fail-on", default="none",
                      choices=["none", "info", "low", "medium", "high", "critical"],
                      help="exit 1 when a finding at this severity exists")
    scan.add_argument("-v", "--verbose", action="store_true")
    scan.add_argument("-q", "--quiet", action="store_true")
    scan.add_argument("--no-progress", action="store_true")


def _add_diff(sub) -> None:
    rules = sub.add_parser("rules", help="list the preflight rules that gate a scan")
    rules.add_argument("--json", action="store_true")
    rules.add_argument("--count", action="store_true", help="one line, for scripts")

    fields = sub.add_parser("fields", help="cross-check report fields: written vs read")
    fields.add_argument("--json", action="store_true")

    footprint = sub.add_parser("footprint", help="how loud was this scan?")
    footprint.add_argument("-r", "--report", required=True, metavar="JSON")
    footprint.add_argument("--requests-per-page", type=float, default=None,
                           metavar="N", help="override the noisy threshold")
    footprint.add_argument("--requests-per-second", type=float, default=None,
                           metavar="N", help="override the fast threshold")
    footprint.add_argument("--json", action="store_true")

    shot = sub.add_parser("shot", help="photograph a page with the local browser")
    shot.add_argument("-u", "--url", required=True)
    shot.add_argument("-o", "--output", default="", metavar="FILE")
    shot.add_argument("--insecure", action="store_true")
    shot.add_argument("--json", action="store_true")

    subs = sub.add_parser("subdomains", help="list subdomains from certificate transparency")
    subs.add_argument("-d", "--domain", required=True, metavar="DOMAIN")
    subs.add_argument("--limit", type=int, default=200)
    subs.add_argument("--timeout", type=float, default=20.0)
    subs.add_argument("--json", action="store_true")

    doctor = sub.add_parser("doctor", help="report what this machine can actually do")
    doctor.add_argument("--json", action="store_true",
                        help="machine-readable, one object per probe")

    history = sub.add_parser("history", help="ask the findings store what changed")
    history.add_argument("action", nargs="?", default="summary",
                         choices=("summary", "stale", "new", "regressed"))
    history.add_argument("--days", type=int, default=30)
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--store", default="", metavar="PATH")
    history.add_argument("--json", action="store_true")

    pack = sub.add_parser("pack", help="write or verify a replayable evidence package")
    pack.add_argument("-r", "--report", default=None, metavar="JSON",
                      help="scan report to pack")
    pack.add_argument("-o", "--output", default=None, metavar="DIR",
                      help="package directory (default: <report>-pack)")
    pack.add_argument("--verify", default=None, metavar="DIR",
                      help="recompute the hashes of an existing package")
    pack.add_argument("--json", action="store_true")

    apk = sub.add_parser("apk", help="read an APK: permissions, endpoints, secrets")
    apk.add_argument("-f", "--file", required=True, metavar="PATH")
    apk.add_argument("--json", action="store_true")

    cve = sub.add_parser("cve", help="look up recorded CVEs for component/version pairs")
    cve.add_argument("--tech", action="append", default=[], metavar="NAME/VERSION",
                     help="repeatable, e.g. tomcat/7.0 or php/7.4.3")
    cve.add_argument("--json", action="store_true")

    service = sub.add_parser("service", help="ask a non-HTTP service one native question")
    service.add_argument("-u", "--url", required=True, metavar="HOST:PORT",
                         help="redis on 6379 if the port is omitted")
    service.add_argument("--service", default="redis",
                         choices=("redis", "memcached"))
    service.add_argument("--timeout", type=float, default=3.0)
    service.add_argument("--json", action="store_true")

    ports = sub.add_parser("ports", help="probe TCP ports and name services by banner")
    ports.add_argument("-u", "--url", required=True, metavar="HOST",
                       help="host or URL (only the host part is used)")
    ports.add_argument("--ports", default="", metavar="SPEC",
                       help="22,80,8000-8010 (default: a curated web-facing set)")
    ports.add_argument("--timeout", type=float, default=1.5)
    ports.add_argument("--concurrency", type=int, default=64)
    ports.add_argument("--json", action="store_true")

    diff = sub.add_parser("diff", help="compare two JSON reports by fingerprint")
    audit = sub.add_parser("audit", help="ask a local model where a check's words and "
                                         "code disagree (claims, never edits)")
    audit.add_argument("-f", "--file", required=True, metavar="PATH")
    audit.add_argument("--model", default="qwen2.5:7b")
    audit.add_argument("--base", default="http://127.0.0.1:11434")
    audit.add_argument("--timeout", type=float, default=180.0)

    ask = sub.add_parser("ask", help="ask a question about one report (report-only "
                                     "answers, grounded or flagged)")
    ask.add_argument("-r", "--report", required=True, metavar="REPORT.json")
    ask.add_argument("-q", "--question", required=True)
    ask.add_argument("--model", default="qwen2.5:7b")
    ask.add_argument("--base", default="http://127.0.0.1:11434")
    ask.add_argument("--timeout", type=float, default=120.0)

    payloads = sub.add_parser("payloads", help="show which payloads a stack would get "
                                              "(dry run: sends nothing)")
    payloads.add_argument("--tech", default="", help="comma separated, e.g. nginx,php")
    payloads.add_argument("--family", default="ssti", help="ssti | sqli")

    mine = sub.add_parser("mine", help="list surface a local model finds in a page "
                                        "(items, never findings)")
    mine.add_argument("-u", "--url", required=True, metavar="URL")
    mine.add_argument("-f", "--file", metavar="PATH", help="read the text from a file instead")
    mine.add_argument("--model", default="qwen2.5:7b")
    mine.add_argument("--base", default="http://127.0.0.1:11434")
    mine.add_argument("--timeout", type=float, default=120.0)

    triage = sub.add_parser("triage", help="summarise a report with a local Ollama model")
    triage.add_argument("-r", "--report", required=True, metavar="REPORT.json")
    triage.add_argument("--model", default="llama3.1", help="model name as shown by ollama list")
    triage.add_argument("--base", default="http://127.0.0.1:11434", help="ollama endpoint")
    triage.add_argument("--rewrite", action="store_true",
                        help="ask the model for plainer wording (goes to summary_ai; "
                             "claims, severity and evidence are untouched)")
    triage.add_argument("--judge", action="store_true",
                        help="ask the model about each finding and annotate the report "
                             "with a verdict (never raises a severity)")
    triage.add_argument("--ai-demote", action="store_true",
                        help="with --judge: move findings the model rejects to info")
    triage.add_argument("--out", metavar="PATH",
                        help="with --judge: write the annotated report here")
    triage.add_argument("--limit", type=int, default=20, help="how many findings to send")
    triage.add_argument("--timeout", type=float, default=120.0)

    diff.add_argument("baseline", metavar="BASELINE.json")
    diff.add_argument("current", metavar="CURRENT.json")
    diff.add_argument("--format", default="console",
                      choices=["console", "json", "markdown"])
    diff.add_argument("-o", "--output", default=None, metavar="FILE",
                      help="write the diff instead of printing it")
    diff.add_argument("--fail-on-new", default="none",
                      choices=["none", "info", "low", "medium", "high", "critical"],
                      help="exit 1 when a NEW finding at this severity appears")


def _add_explain(sub) -> None:
    explain = sub.add_parser("explain", help="show a check's full metadata")
    explain.add_argument("check_id", metavar="ID")


def _add_init(sub) -> None:
    init = sub.add_parser("init-config", help="print a starter YAML configuration")
    init.add_argument("--write", metavar="PATH", default=None,
                      help="write the file instead of printing it")


def _add_proof(sub) -> None:
    view = sub.add_parser("proof", help="show how much each finding actually proves")
    view.add_argument("reports", nargs="*", default=None,
                      help="report files or directories (default: reports)")
    view.add_argument("--limit", type=int, default=10,
                      help="how many weakest findings to list (0 = none)")
    view.add_argument("--json", action="store_true", help="machine-readable output")


def _add_rulehealth(sub) -> None:
    health = sub.add_parser("rulehealth",
                            help="per-check hit history derived from saved reports")
    health.add_argument("reports", nargs="*", default=None,
                        help="report files or directories (default: reports)")
    health.add_argument("--days", type=int, default=30,
                        help="a check counts as stale after this many days")
    health.add_argument("--limit", type=int, default=20, help="rows to print")
    health.add_argument("--json", action="store_true", help="machine-readable output")


def _add_desktop(sub) -> None:
    desk = sub.add_parser("desktop", help="open the Electron shell around the console")
    desk.add_argument("--electron", default=None, metavar="PATH",
                      help="Electron binary (default: LOWHUNT_ELECTRON, node_modules, PATH)")
    desk.add_argument("--port", default="8808", metavar="PORT",
                      help="console port the shell should load")
    desk.add_argument("--no-sandbox", action="store_true",
                      help="pass --no-sandbox; needed where the OS sandbox is unavailable")


def _add_ui(sub) -> None:
    ui = sub.add_parser("ui", help="start the local web console (browser UI)")
    ui.add_argument("--host", default="127.0.0.1", metavar="HOST",
                    help="bind address (loopback by default; this is a single-user tool)")
    ui.add_argument("--port", type=int, default=8808, metavar="PORT")
    ui.add_argument("-o", "--output", default="reports/ui", metavar="DIR",
                    help="where job reports and history.json live")
    ui.add_argument("--token", default="", metavar="TOKEN",
                    help="require this token for /api calls (auto-generated when "
                         "--host is not loopback)")
    ui.add_argument("--no-open", action="store_true",
                    help="do not open a browser tab")
    ui.add_argument("--lang", default="zh", choices=["en", "zh", "ja"],
                    help="check names and labels language")


def _add_mcp(sub) -> None:
    mcp = sub.add_parser("mcp",
                         help="serve the scanner to AI agents (Model Context Protocol)")
    mcp.add_argument("--allow-target", action="append", default=[], metavar="SPEC",
                     help="target an agent may scan: host glob (*.staging.example.com) "
                          "or CIDR (10.0.0.0/24); repeatable. Without it only "
                          "loopback is allowed")
    mcp.add_argument("--max-profile", default="standard",
                     choices=["quick", "standard", "full"],
                     help="highest profile an agent may request (default: standard)")
    mcp.add_argument("--max-safety-level", default="safe",
                     choices=["passive", "safe", "intrusive", "dangerous"],
                     help="ceiling on check intrusiveness for agents "
                          "(default: safe; dangerous needs an explicit pass)")
    mcp.add_argument("--max-pages-cap", type=int, default=25, metavar="N",
                     help="ceiling on the max_pages an agent may request (default: 25)")
    mcp.add_argument("--accounts", default="", metavar="YAML",
                     help="YAML file of named sign-in accounts agents may use by "
                          "name (credentials stay on the server)")
    mcp.add_argument("-o", "--output", default="reports", metavar="DIR",
                     help="where agent scan reports are written")


def _add_compliance(sub) -> None:
    comp = sub.add_parser("compliance",
                          help="map a JSON report to WSTG / CWE / OWASP")
    comp.add_argument("report", metavar="REPORT.json",
                      help="a JSON report produced by 'lowhunt scan'")
    comp.add_argument("--format", default="markdown", choices=["markdown", "json"],
                      help="output format (default: markdown)")
    comp.add_argument("-o", "--output", default=None, metavar="FILE",
                      help="write to this file instead of stdout")


def _add_baseline(sub) -> None:
    base = sub.add_parser("baseline", help="manage expiring ignore rules")
    actions = base.add_subparsers(dest="baseline_action", required=True)
    create = actions.add_parser("create", help="freeze a report's findings as rules")
    create.add_argument("report", metavar="REPORT.json")
    create.add_argument("-o", "--output", required=True, metavar="BASELINE.json")
    create.add_argument("--ttl-days", type=int, default=30,
                        help="rules expire after N days (0 = never; default: 30)")
    create.add_argument("--reason", default="accepted risk",
                        help="why these findings are accepted")
    check = actions.add_parser("check", help="compare a report against a baseline")
    check.add_argument("report", metavar="REPORT.json")
    check.add_argument("--baseline", required=True, metavar="BASELINE.json")
    check.add_argument("--fail-on-new", default="none",
                       choices=["none", "info", "low", "medium", "high", "critical"],
                       help="exit 1 when a new active finding reaches this severity")
    check.add_argument("--format", default="console", choices=["console", "json", "markdown"])
    listing = actions.add_parser("list", help="show the rules in a baseline")
    listing.add_argument("baseline", metavar="BASELINE.json")
    listing.add_argument("--format", default="markdown", choices=["markdown", "json"])


def _add_safety(sub) -> None:
    safe = sub.add_parser("safety",
                          help="show the intrusiveness ladder and check counts")
    safe.add_argument("--format", default="markdown", choices=["markdown", "json"])


def _add_cbom(sub) -> None:
    cbom = sub.add_parser("cbom",
                          help="emit a CycloneDX CBOM from a live TLS handshake")
    cbom.add_argument("target", metavar="HOST[:PORT]|URL",
                      help="TLS service to inspect")
    cbom.add_argument("--format", default="json", choices=["json", "markdown"])
    cbom.add_argument("--timeout", type=float, default=8.0)
    cbom.add_argument("-o", "--output", default=None, metavar="FILE",
                      help="write to this file instead of stdout")


def _add_report(sub) -> None:
    rep = sub.add_parser(
        "report",
        help="re-render a saved JSON report into other formats, offline",
    )
    rep.add_argument("report", metavar="REPORT.json",
                     help="a JSON report produced by 'lowhunt scan'")
    rep.add_argument("--format", default="html,markdown,sarif",
                     help="comma separated formats (default: html,markdown,sarif)")
    rep.add_argument("-o", "--output", default=None, metavar="DIR",
                     help="output directory (default: next to the JSON report)")
    rep.add_argument("--min-severity", default=None,
                     choices=["info", "low", "medium", "high", "critical"],
                     help="drop findings below this severity")
    rep.add_argument("--min-confidence", default=None,
                     choices=["tentative", "firm", "confirmed"],
                     help="drop findings below this confidence")
    rep.add_argument("--min-proof", default=None,
                     choices=["fingerprint", "differential", "confirmed"],
                     help="drop findings below this proof tier")
    rep.add_argument("--print", dest="print_console", action="store_true",
                     help="also print the console summary to stdout")


__all__ = ["DEFAULT_CONFIG_YAML", "build_parser"]
