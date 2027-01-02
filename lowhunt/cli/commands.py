"""Subcommand implementations.

Two scan paths, deliberately separate:

* ``_run_sequential`` keeps the streaming UX (progress, per-target report) for
  the common single-target case;
* ``_run_batch`` fans out across targets and only serialises the *output*, not
  the scanning, so a 200-host run does not take six minutes of wall clock.

Both share the same per-target body (``_scan_one``), so behaviour cannot drift.
"""

from __future__ import annotations

import json
import argparse
import asyncio
import os
import sys
from dataclasses import replace
from typing import Sequence
from urllib.parse import urlsplit

from lowhunt.utils import LOG

from lowhunt.config import ScanConfig, default_config_path, load_targets_file
from lowhunt.engine import ScanEngine
from lowhunt.models import ScanResult, Severity
from lowhunt.registry import describe_checks, discover, select
from lowhunt.report import ConsoleReporter, write_all
from lowhunt.utils import ensure_dir, setup_logging, slugify

from lowhunt.cli.parser import DEFAULT_CONFIG_YAML
from lowhunt.cli.progress import Progress


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #


def cmd_scan(args: argparse.Namespace) -> int:
    from lowhunt import i18n

    i18n.set_language(getattr(args, "lang", None) or "en")
    config_path = args.config or default_config_path()
    try:
        config = ScanConfig.from_yaml(config_path) if config_path else ScanConfig()
    except (OSError, ValueError) as exc:
        # A missing or non-UTF-8 file is a one-line problem; a traceback makes it
        # look like a crash in the scanner instead of a typo in the path.
        print(f"error: {exc}", file=sys.stderr)
        return 2

    targets = list(args.url)
    if args.targets_file:
        targets.extend(load_targets_file(args.targets_file))
    if targets:
        config.targets = targets

    if getattr(args, "password_stdin", False):
        import sys as _sys

        typed = _sys.stdin.readline().strip()
        if typed:
            config.auth = dict(config.auth or {})
            config.auth["password"] = typed
    config = _apply_overrides(config, args)
    # Either flag means "keep a progress file"; only --resume also skips work.
    if getattr(args, "resume", False) or getattr(args, "state_dir", None):
        config.state_enabled = True
    config = _polite_for_real_targets(config, explicit_rate=args.rate is not None)
    setup_logging(config.log_level)
    if getattr(args, "log_json", False):
        from lowhunt import logjson

        logjson.configure(True)

    problems = config.validate()
    if problems:
        for problem in problems:
            print(f"error: {problem}", file=sys.stderr)
        return 2
    # Before the first request: does this configuration need something the machine
    # cannot provide? A warning here replaces ten minutes of a feature silently doing
    # nothing, which is indistinguishable from "no findings" in the report.
    from lowhunt import doctor, preflight

    capability = {probe.name: probe.ok for probe in doctor.run()}
    verdict = preflight.check(config, capability)
    if verdict.blockers:
        for blocker in verdict.blockers:
            print("error: " + blocker, file=sys.stderr)
        print("error: refusing to start; run 'lowhunt doctor' for the environment report",
              file=sys.stderr)
        return 2
    for warning in verdict.warnings:
        print("warning: " + warning, file=sys.stderr)

    if getattr(args, "check_config", False):
        # The point of this flag is that it answers without touching the network - and
        # the preflight answers exactly that question, so it runs first and its
        # warnings belong in this answer too.
        print("config ok · %d target(s) · profile %s · formats %s · %d warning(s)"
              % (len(config.targets), config.profile, ",".join(config.formats),
                 len(verdict.warnings)))
        return 0

    try:
        checks = select(config, check_ids=args.check or None)
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not checks:
        print("error: no checks selected (check --min-severity / --tags / --skip)",
              file=sys.stderr)
        return 2

    return asyncio.run(_run_scan(config, checks, args))


#: Hosts that cannot belong to anybody else. A scan against these cannot annoy a
#: stranger, so the library default (15 requests/second) is fine.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "0.0.0.0"})

#: What a non-loopback target gets when --rate was not chosen explicitly. Five
#: requests per second is slow enough to stay out of most WAF rate limits, and the
#: point of a scan is to be believed, not to be finished first.
POLITE_RATE = 5.0


def _expand_formats(raw: str) -> list[str]:
    """``--format all`` means every file format; console stays opt-in.

    Writing the list out by hand is easy to get wrong (and "all" was simply
    rejected with "unknown output format"), which is a poor answer to the most
    natural request there is.
    """
    wanted = [item.strip() for item in (raw or "").split(",") if item.strip()]
    if "all" not in wanted:
        return wanted
    from lowhunt.report import available

    everything = [name for name in available() if name != "console"]
    rest = [name for name in wanted if name != "all"]
    return everything + [name for name in rest if name not in everything]


def _polite_for_real_targets(config: ScanConfig, *, explicit_rate: bool) -> ScanConfig:
    """Lower the default rate for targets that are not ours.

    The library default is 15 req/s, which is fine against a local fixture and
    brisk against somebody else's production site. An explicit --rate always wins:
    the operator is allowed to know better. Nothing else is changed - concurrency,
    robots handling and the request ceiling stay exactly as configured.
    """
    if explicit_rate or config.rate <= POLITE_RATE:
        return config
    hosts = {(urlsplit(target).hostname or "").lower() for target in config.targets}
    hosts.discard("")
    local_only = all(
        host in LOOPBACK_HOSTS or host.endswith(".localhost") for host in hosts
    )
    if not hosts or local_only:
        return config
    LOG.warning(
        "rate lowered to %.0f req/s for %s (pass --rate to override)",
        POLITE_RATE, ", ".join(sorted(hosts)[:3]),
    )
    return replace(config, rate=POLITE_RATE)


def _apply_overrides(config: ScanConfig, args: argparse.Namespace) -> ScanConfig:
    """CLI flags over YAML over defaults - the only place that ordering lives."""
    headers = dict(config.extra_headers)
    for raw in args.header:
        if ":" in raw:
            key, _, value = raw.partition(":")
            headers[key.strip()] = value.strip()
    cookies = dict(config.cookies)
    for raw in args.cookie:
        if "=" in raw:
            key, _, value = raw.partition("=")
            cookies[key.strip()] = value.strip()

    overrides: dict[str, object] = {
        # --profile used to be parsed and then dropped: the flag was accepted,
        # the catalogue stayed at full, and a "quick" scan made 2028 probes
        # instead of 155. It is a knob, not a decoration.
        "har_path": getattr(args, "har", None),
        "feedback_db": getattr(args, "feedback_db", None) or "",
        "rotate_identity": bool(getattr(args, "rotate_identity", False)),
        "http2": bool(getattr(args, "http2", False)),
        "proxy_pool": getattr(args, "proxy_pool", "") or "",
        "proxy_cooldown": float(getattr(args, "proxy_cooldown", 300.0) or 300.0),
        "port_scan": bool(getattr(args, "port_scan", False)),
        "port_list": getattr(args, "port_list", "") or "",
        "port_timeout": float(getattr(args, "port_timeout", 1.5) or 1.5),
        "cache_db": getattr(args, "cache_db", None) or "",
        "cache_ttl": float(getattr(args, "cache_ttl", 0.0) or 0.0),
        "findings_path": getattr(args, "findings_jsonl", None),
        #: parsed but never applied once before (the --profile lesson): a flag that
        #: does not reach ScanConfig is worse than no flag at all
        "timing": getattr(args, "timing", None),
        # --autoscale now means "the pool may GROW when the target is calm";
        # shrinking under backpressure is the default and needs no flag.
        "autoscale_growth": getattr(args, "autoscale", None),
        "profile": getattr(args, "profile", None),
        "safety_level": getattr(args, "safety_level", None),
        "transport": getattr(args, "transport", None),
        "output_dir": args.output,
        "concurrency": args.concurrency,
        "rate": args.rate,
        "timeout": args.timeout,
        "max_pages": args.max_pages,
        "max_depth": args.max_depth,
        "max_requests": args.max_requests,
        "deadline": args.deadline,
        "render": True if getattr(args, "render", False) else None,
        "render_max": getattr(args, "render_max", None),
        "render_browser": getattr(args, "render_browser", None),
        "render_concurrency": getattr(args, "render_concurrency", None),
        "resume": True if getattr(args, "resume", False) else None,
        "state_dir": getattr(args, "state_dir", None),
        "min_severity": args.min_severity,
        "min_confidence": getattr(args, "min_confidence", None),
        "min_proof": getattr(args, "min_proof", None),
        "tags": ([t.strip() for t in args.tags.split(",") if t.strip()]
                 if args.tags else None),
        "proxy": args.proxy,
        "verify_tls": False if args.insecure else (True if args.verify_tls else None),
        "extra_headers": headers or None,
        "cookies": cookies or None,
        "include_evidence": False if args.no_evidence else None,
        "log_level": "debug" if args.verbose else ("error" if args.quiet else None),
    }
    if args.format:
        overrides["formats"] = _expand_formats(args.format)
    if args.exclude:
        overrides["exclude_patterns"] = list(config.exclude_patterns) + args.exclude
    if args.extra_host:
        overrides["extra_hosts"] = list(config.extra_hosts) + args.extra_host
    if getattr(args, "no_catalogue_gate", False):
        overrides["catalogue_gate"] = False
    if getattr(args, "ai_plan", False):
        overrides["ai_plan"] = True
    if getattr(args, "ai_payloads", False):
        overrides["ai_payloads"] = True
    if getattr(args, "brute", 0):
        overrides["dir_brute"] = int(args.brute)
    if args.no_robots:
        overrides["respect_robots"] = False
    if args.no_subdomains:
        overrides["crawl_subdomains"] = False
    if args.aggressive:
        overrides["aggressive"] = True
    if args.skip:
        overrides["disable"] = list(config.disable) + args.skip

    merged = config.merged({k: v for k, v in overrides.items() if v is not None})
    if args.check:
        merged.enable = list(args.check)
    return merged


async def _run_scan(config: ScanConfig, checks, args: argparse.Namespace) -> int:
    target_concurrency = max(1, args.target_concurrency or 1)
    if target_concurrency > 1 and len(config.targets) > 1:
        return await _run_batch(config, checks, args, target_concurrency)
    return await _run_sequential(config, checks, args)


async def _run_sequential(config: ScanConfig, checks, args: argparse.Namespace) -> int:
    console = ConsoleReporter(
        show_evidence=args.show_evidence and not args.no_evidence,
        verbose=args.verbose or args.show_evidence,
    )
    write_console = "console" in config.formats and not args.quiet
    show_progress = (
        not args.no_progress
        and not args.quiet
        and sys.stderr.isatty()
        and "console" in config.formats
    )

    results: list[ScanResult] = []
    exit_code = 0
    fail_on = Severity.parse(args.fail_on) if args.fail_on != "none" else None

    for index, raw_target in enumerate(config.targets, 1):
        label = f"[{index}/{len(config.targets)}] {raw_target}"
        progress = Progress(label) if show_progress else None
        engine = ScanEngine(config.for_target(raw_target), checks=checks)
        if progress:
            engine.on_page = progress.update
            progress.start()
        try:
            result = await engine.scan(raw_target.strip())
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            exit_code = 2
            if progress:
                progress.stop()
            continue
        except Exception as exc:
            print(f"error: {raw_target}: {type(exc).__name__}: {exc}", file=sys.stderr)
            exit_code = 2
            if progress:
                progress.stop()
            continue
        finally:
            if progress:
                progress.stop()

        _apply_baseline(result, args)
        results.append(result)
        exit_code = max(exit_code, _publish(result, config, console, args, write_console))
        if _nothing_fetched(result):
            # A scan that never reached the target reported 0 findings and exit 0,
            # which reads as a clean bill of health in a CI pipeline. Say so.
            print(f"error: nothing could be fetched from {result.target.url}",
                  file=sys.stderr)
            exit_code = max(exit_code, 2)
        if fail_on is not None and _exceeds(result, fail_on):
            exit_code = max(exit_code, 1)

    if len(results) > 1 and not args.quiet:
        _print_batch_summary(results)
    return exit_code


async def _run_batch(
    config: ScanConfig, checks, args: argparse.Namespace, concurrency: int
) -> int:
    """Scan N targets at once; serialise only the reporting."""
    console = ConsoleReporter(
        show_evidence=args.show_evidence and not args.no_evidence,
        verbose=args.verbose or args.show_evidence,
    )
    write_console = "console" in config.formats and not args.quiet
    fail_on = Severity.parse(args.fail_on) if args.fail_on != "none" else None

    gate = asyncio.Semaphore(concurrency)
    output_lock = asyncio.Lock()
    results: list[ScanResult] = []
    state = {"exit": 0}

    async def one(raw: str) -> None:
        async with gate:
            engine = ScanEngine(config.for_target(raw), checks=checks)
            try:
                result = await engine.scan(raw.strip())
            except Exception as exc:
                async with output_lock:
                    print(f"error: {raw}: {type(exc).__name__}: {exc}", file=sys.stderr)
                    state["exit"] = 2
                return
        async with output_lock:
            _apply_baseline(result, args)
            results.append(result)
            if write_console:
                console.print_result(result)
            state["exit"] = max(state["exit"], _publish(result, config, console, args, False))
            if _nothing_fetched(result):
                print(f"error: nothing could be fetched from {result.target.url}",
                      file=sys.stderr)
                state["exit"] = max(state["exit"], 2)
            if fail_on is not None and _exceeds(result, fail_on):
                state["exit"] = max(state["exit"], 1)

    await asyncio.gather(*(one(raw) for raw in config.targets))
    if not args.quiet:
        _print_batch_summary(results)
    return state["exit"]


def _apply_baseline(result: ScanResult, args: argparse.Namespace) -> None:
    """Suppress known findings; expired rules resurface and are announced."""
    path = getattr(args, "baseline", None)
    if not path:
        return
    from lowhunt import baseline as baseline_mod

    try:
        base = baseline_mod.Baseline.load(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: baseline {path}: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    expired, suppressed = baseline_mod.apply_to_result(result, base)
    if not getattr(args, "quiet", False):
        if suppressed:
            print(f"baseline: suppressed {suppressed} known finding(s)", file=sys.stderr)
        for rule in expired:
            print(f"baseline: rule {rule.fingerprint} expired "
                  f"({rule.expires_at}); finding is active again", file=sys.stderr)


def _publish(
    result: ScanResult,
    config: ScanConfig,
    console: ConsoleReporter,
    args: argparse.Namespace,
    write_console: bool,
) -> int:
    """Print + persist one result. Returns a nonzero code only on write failure."""
    if write_console:
        console.print_result(result)

    # The stem used to be host + second, which silently overwrote reports when
    # several ports on one host were scanned in the same second: a five-target
    # run against 127.0.0.1:932x produced two files. The port is part of a
    # target's identity, so it belongs in the name.
    host = slugify(result.target.host)
    port = getattr(result.target, "port", None)
    if port and port not in (80, 443):
        host = f"{host}_{port}"
    stem = f"lowhunt-{host}-{_stamp(result)}"
    # Two targets can share host, port AND second: three paths of one site with
    # --target-concurrency 3 landed in the same second and one report was lost.
    # Only widen the name when a clobber would actually happen.
    if any(os.path.exists(os.path.join(config.output_dir, f"{stem}{ext}"))
           for ext in (".json", ".html", ".md", ".sarif", ".csv", ".xml", ".txt")):
        import hashlib

        digest = hashlib.sha1(result.target.url.encode("utf-8")).hexdigest()[:6]
        stem = f"{stem}-{digest}"
    try:
        written = write_all(
            result, config.formats, config.output_dir, stem,
            include_evidence=config.include_evidence,
        )
    except Exception as exc:
        print(f"error: could not write report: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "bundle", False):
        try:
            from lowhunt import bundle

            archive = bundle.build(
                result, config.output_dir, stem,
                include_evidence=config.include_evidence,
            )
            if not args.quiet:
                print(f"bundle: {archive}")
        except Exception as exc:  # noqa: S110 - the reports are already written
            print(f"warning: could not build the bundle: {exc}", file=sys.stderr)

    if written and not args.quiet:
        for path in written:
            print(f"report: {path}", file=sys.stderr)
    if getattr(args, "compliance", False):
        from lowhunt import compliance

        summary = compliance.compliance_summary(
            result.findings, checks_run=[f.check_id for f in result.findings]
        )
        sidecar = os.path.join(config.output_dir, f"{stem}.compliance.json")
        try:
            with open(sidecar, "w", encoding="utf-8") as fh:
                json.dump(summary, fh, indent=2, ensure_ascii=False)
        except OSError as exc:
            print(f"warning: could not write compliance summary: {exc}", file=sys.stderr)
        else:
            if not args.quiet:
                print(f"compliance: {sidecar}", file=sys.stderr)
    return 0


def _exceeds(result: ScanResult, threshold: Severity) -> bool:
    return any(f.severity.value >= threshold.value for f in result.findings)


def _print_batch_summary(results: Sequence[ScanResult]) -> None:
    try:
        from rich.console import Console
        from rich.table import Table
    except ImportError:  # pragma: no cover
        for r in results:
            print(f"{r.target.url}: {len(r.findings)} finding(s), risk {r.risk_score}")
        return
    console = Console()
    table = Table(title="batch summary", header_style="bold", box=None)
    table.add_column("Target", ratio=3)
    for label in ("Crit", "High", "Med", "Low", "Info", "Risk"):
        table.add_column(label, justify="right")
    for result in results:
        counts = result.counts()
        table.add_row(
            result.target.url,
            str(counts["critical"]), str(counts["high"]), str(counts["medium"]),
            str(counts["low"]), str(counts["info"]), str(result.risk_score),
        )
    console.print(table)


def _nothing_fetched(result: ScanResult) -> bool:
    """True when the scan never got a single byte from the target."""
    stats = result.stats
    return not stats.pages and not stats.requests


def _stamp(result: ScanResult) -> str:
    raw = result.started_at or ""
    digits = "".join(ch for ch in raw if ch.isdigit())[:14]
    return digits or "00000000000000"


# --------------------------------------------------------------------------- #
# other commands
# --------------------------------------------------------------------------- #


def cmd_db(args: argparse.Namespace) -> int:
    """Query or populate the asset store."""
    from lowhunt import store

    action = getattr(args, "action", "stats") or "stats"
    path = getattr(args, "store", "") or None
    argv = list(getattr(args, "target", None) or [])

    if action == "path":
        print(str(path or store.DEFAULT_PATH))
        return 0

    conn = store.connect(path)
    try:
        if action == "import":
            summary = store.import_paths(conn, argv or ["reports"])
            print(json.dumps(summary, ensure_ascii=False))
            return 0
        if action == "top":
            limit = getattr(args, "limit", 20)
            if argv and str(argv[0]).isdigit():
                limit = int(argv[0])
            rows = store.top_findings(conn, limit=limit)
            if getattr(args, "json", False):
                print(json.dumps(rows, ensure_ascii=False, indent=1))
            else:
                for row in rows:
                    print(row["severity"].ljust(8) + row["status"].ljust(8)
                          + str(row["runs"]).rjust(3) + "x  " + row["check_id"].ljust(14)
                          + row["title"][:60])
            return 0
        if action == "search":
            query = " ".join(argv)
            rows = store.search(conn, query, limit=getattr(args, "limit", 20))
            if getattr(args, "json", False):
                print(json.dumps(rows, ensure_ascii=False, indent=1))
            else:
                for row in rows:
                    print(row["severity"].ljust(8) + row["check_id"].ljust(14)
                          + (row["hit"] or row["title"])[:90])
            return 0
        if action == "mark":
            if not argv:
                print("error: db mark needs a fingerprint", file=sys.stderr)
                return 2
            changed = store.mark(conn, argv[0], getattr(args, "status", "open"),
                                 getattr(args, "note", ""))
            print(("marked " if changed else "not found: ") + argv[0])
            return 0 if changed else 1
        if action == "similar":
            from lowhunt import similar

            if not argv:
                print("error: db similar needs a fingerprint", file=sys.stderr)
                return 2
            target = conn.execute(
                "SELECT fingerprint, check_id, url, title, status FROM finding"
                " WHERE fingerprint=?", (argv[0],)).fetchone()
            if target is None:
                print("not found: " + argv[0], file=sys.stderr)
                return 1
            rows = [dict(row) for row in conn.execute(
                "SELECT fingerprint, check_id, url, title, status FROM finding"
                " LIMIT 2000")]
            ranker = similar.Ranker(conn)
            hits = ranker.rank(dict(target), rows,
                               limit=int(getattr(args, "limit", 5) or 5))
            if getattr(args, "json", False):
                print(json.dumps([hit.as_dict() for hit in hits], ensure_ascii=False,
                                 indent=1))
            elif not hits:
                print("no similar finding")
            else:
                for hit in hits:
                    print("%.2f  %-14s %-8s %s" % (hit.score, hit.check_id,
                                                   hit.status, (hit.url or "")[:70]))
                    print("      " + hit.why)
            return 0
        report = store.stats(conn)
        if getattr(args, "json", False):
            print(json.dumps(report, ensure_ascii=False, indent=1))
        else:
            for key, value in report.items():
                print(key.ljust(18) + json.dumps(value, ensure_ascii=False)[:100])
        return 0
    finally:
        conn.close()


def cmd_kb(args: argparse.Namespace) -> int:
    """Inspect, validate or regenerate lowhunt/kb/data."""
    from lowhunt import kb

    action = getattr(args, "action", "stats") or "stats"
    if action == "paths":
        for name in sorted(kb.available()):
            print(name)
        return 0
    if action == "verify":
        problems = kb.verify()
        if getattr(args, "json", False):
            print(json.dumps({"problems": problems}, ensure_ascii=False, indent=1))
        elif problems:
            for problem in problems:
                print("FAIL " + problem)
        else:
            print("knowledge base ok: " + str(len(kb.available())) + " files")
        return 0 if not problems else 1
    if action == "fetch":
        import subprocess

        script = pathlib.Path(__file__).resolve().parent.parent.parent / "tools" / "fetch_kb.py"
        if not script.is_file():
            print("error: " + str(script) + " is not present", file=sys.stderr)
            return 2
        argv = [sys.executable, str(script)]
        only = getattr(args, "only", "") or ""
        if only:
            argv += ["--only", only]
        if getattr(args, "refresh", False):
            argv.append("--refresh")
        return subprocess.call(argv)
    report = kb.stats()
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=1))
        return 0
    print("knowledge base: " + report["dir"])
    if not report["present"]:
        print("  not generated yet - run: lowhunt kb fetch")
        return 1
    if report["generated_at"]:
        print("  generated: " + report["generated_at"])
    for name, count in sorted(report["counts"].items()):
        print("  " + name.ljust(20) + str(count))
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    """Serve the scanner to AI agents over MCP (stdio)."""
    from lowhunt import mcpserver

    return mcpserver.serve(
        allow_targets=list(getattr(args, "allow_target", None) or []),
        max_profile=getattr(args, "max_profile", "standard"),
        max_pages_cap=int(getattr(args, "max_pages_cap", 25)),
        output_dir=getattr(args, "output", "reports"),
        max_safety_level=getattr(args, "max_safety_level", "safe"),
        accounts_file=getattr(args, "accounts", "") or "",
    )


def cmd_list_checks(args: argparse.Namespace) -> int:
    discover()
    print(describe_checks())
    return 0


def cmd_formats(args: argparse.Namespace) -> int:
    from lowhunt.report import available
    for name in available():
        print(name)
    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    metas = {m.id: m for m in discover()}
    meta = metas.get(args.check_id)
    if meta is None:
        # ``metas`` is keyed by id, so iterating it walks the keys (plain
        # strings) and ``m.id`` used to crash with an AttributeError before the
        # friendly message could print. Suggest from the values, capped: a
        # loose needle like "NUC" matches thousands of imported checks.
        needle = args.check_id.lower()
        close = [m.id for m in metas.values() if needle in m.id.lower()][:8]
        print(f"unknown check id: {args.check_id}", file=sys.stderr)
        if close:
            print("did you mean: " + ", ".join(close), file=sys.stderr)
        return 2
    for key, value in (
        ("id", meta.id),
        ("name", meta.name),
        ("severity", meta.severity.label),
        ("tags", ", ".join(meta.tags)),
        ("cwe", ", ".join(meta.cwe) or "-"),
        ("owasp", ", ".join(meta.owasp) or "-"),
        ("aggressive", "yes" if meta.aggressive else "no"),
        ("cost", f"~{meta.cost} request(s) per target"),
        ("summary", meta.summary),
        ("remediation", meta.remediation or "-"),
    ):
        print(f"{key:<12} {value}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    if args.write:
        path = args.write
        ensure_dir(os.path.dirname(os.path.abspath(path)))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(DEFAULT_CONFIG_YAML)
        print(f"wrote {path}", file=sys.stderr)
        return 0
    print(DEFAULT_CONFIG_YAML, end="")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    """Ask a local model where a check's words and its code disagree."""
    from lowhunt import audit as audit_mod
    from lowhunt import triage as triage_mod
    from lowhunt import triage as triage_mod

    try:
        with open(args.file, "r", encoding="utf-8") as handle:
            source = handle.read()
    except OSError as exc:
        print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
        return 2
    try:
        claims, digest = audit_mod.audit(source, model=args.model, path=args.file,
                                         base=args.base, timeout=args.timeout)
    except triage_mod.TriageUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        print(f"hint: start ollama and pull a model, e.g. 'ollama pull {args.model}'",
              file=sys.stderr)
        return 2
    if not claims:
        print("no disagreement found (model %s, prompt %s)" % (args.model, digest))
        return 0
    for claim in claims:
        print("%s:%d" % (args.file, claim.line))
        print("  says: " + claim.claim)
        print("  code: " + claim.why)
    print("%d claim(s) · model %s · prompt %s - claims are questions, not fixes"
          % (len(claims), args.model, digest))
    return 0


def cmd_ask(args: argparse.Namespace) -> int:
    """Answer a question about one report, from that report only."""
    from lowhunt import ask as ask_mod

    try:
        with open(args.report, "r", encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {args.report}: {exc}", file=sys.stderr)
        return 2
    result = ask_mod.answer(report, args.question, model=args.model, base=args.base,
                            timeout=args.timeout)
    if result["degraded"]:
        print("error: " + str(result.get("detail") or "no answer"), file=sys.stderr)
        return 2
    print(result["answer"])
    print("-- grounded: %s · model %s · context %s"
          % ("yes" if result["grounded"] else "NO - answer named things the report "
             "does not contain", args.model, result["digest"]), file=sys.stderr)
    return 0 if result["grounded"] else 1


def cmd_payloads(args: argparse.Namespace) -> int:
    """Print which payloads this stack would get, and why. Sends nothing."""
    from lowhunt import payloads as payloads_mod

    tech = [part.strip() for part in (args.tech or "").split(",") if part.strip()]
    rows = payloads_mod.for_tech(tech, family=args.family)
    if not rows:
        print("no payloads for family " + str(args.family) +
              " (known: " + ", ".join(payloads_mod.families()) + ")", file=sys.stderr)
        return 2
    print("family " + args.family + " · tech " + (", ".join(tech) or "none detected"))
    print(payloads_mod.explain(rows))
    print("%d payload(s); nothing was sent" % len(rows))
    return 0


def cmd_mine(args: argparse.Namespace) -> int:
    """List the surface a local model finds in one page. Never produces findings."""
    from lowhunt import mine as mine_mod

    if getattr(args, "file", ""):
        try:
            with open(args.file, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            with urllib.request.urlopen(args.url, timeout=20) as response:
                text = response.read(400_000).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001 - a fetch failure is not a crash
            print(f"error: cannot fetch {args.url}: {exc}", file=sys.stderr)
            return 2
    items, digest = mine_mod.mine(text, model=args.model, base=args.base,
                                  timeout=args.timeout)
    if not items:
        print("no surface found (model " + args.model + ", prompt " + digest + ")")
        return 0
    for item in items:
        print(item.kind.ljust(9) + item.value)
    print("%d item(s) · model %s · prompt %s" % (len(items), args.model, digest))
    return 0


def cmd_triage(args: argparse.Namespace) -> int:
    """Ask a local Ollama model to prioritise a finished report."""
    from lowhunt import triage as triage_mod

    try:
        with open(args.report, "r", encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {args.report}: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "rewrite", False):
        from lowhunt import judge as judge_mod
        from lowhunt import rewrite as rewrite_mod

        judged: dict = {}
        rewritten: dict = {}
        degraded = 0
        for finding in report.get("findings") or []:
            key = str(finding.get("id") or "")
            if getattr(args, "judge", False):
                verdict = judge_mod.judge(finding, model=args.model, base=args.base,
                                          timeout=args.timeout)
                judged[key] = verdict
                if verdict.degraded:
                    degraded += 1
            text, digest = rewrite_mod.rewrite(finding, model=args.model,
                                               base=args.base, timeout=args.timeout)
            if text:
                rewritten[key] = (text, digest)
        annotated = rewrite_mod.apply(report, rewritten)
        if judged:
            annotated = judge_mod.annotate(
                annotated, judged, demote=bool(getattr(args, "ai_demote", False)))
        target = getattr(args, "out", "") or ""
        if target:
            with open(target, "w", encoding="utf-8") as handle:
                json.dump(annotated, handle, ensure_ascii=False, indent=1)
            print("annotated report: " + target)
        print("rewritten %d finding(s); %d kept the original wording"
              % (annotated.get("ai_rewritten", 0),
                 len(report.get("findings") or []) - annotated.get("ai_rewritten", 0)))
        if judged:
            print("judged %d finding(s), %d degraded" % (len(judged), degraded))
        return 0
    if getattr(args, "judge", False):
        from lowhunt import judge as judge_mod

        verdicts: dict = {}
        degraded = 0
        for finding in report.get("findings") or []:
            verdict = judge_mod.judge(finding, model=args.model, base=args.base,
                                      timeout=args.timeout)
            verdicts[str(finding.get("id") or "")] = verdict
            if verdict.degraded:
                degraded += 1
        annotated = judge_mod.annotate(report, verdicts,
                                       demote=bool(getattr(args, "ai_demote", False)))
        target = getattr(args, "out", "") or ""
        if target:
            with open(target, "w", encoding="utf-8") as handle:
                json.dump(annotated, handle, ensure_ascii=False, indent=1)
            print("annotated report: " + target)
        decided = len(verdicts) - degraded
        print("judged %d finding(s): %d decided, %d degraded"
              % (len(verdicts), decided, degraded))
        if annotated.get("ai_demoted"):
            print("demoted to info: %d" % annotated["ai_demoted"])
        return 0
    try:
        text = triage_mod.triage(report, args.model, base=args.base,
                                 limit=args.limit, timeout=args.timeout)
    except triage_mod.TriageUnavailable as exc:
        print(f"error: {exc}", file=sys.stderr)
        print("hint: start ollama and pull a model, e.g. 'ollama pull llama3.1'", file=sys.stderr)
        return 2
    print(text)
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    """The preflight table, printed for review. Nothing is run against a target."""
    from lowhunt import preflight

    table = preflight.describe()
    blockers = sum(1 for row in table if row["blocker"])
    if getattr(args, "count", False):
        print("%d rule(s) · %d blocker(s)" % (len(table), blockers))
        return 0
    if getattr(args, "json", False):
        print(json.dumps(table, ensure_ascii=False, indent=1))
        return 0
    for row in table:
        print("%-8s %-26s %s" % ("BLOCK" if row["blocker"] else "warn", row["name"],
                                 row["message"][:80]))
    print("%d rule(s) · %d blocker(s)" % (len(table), blockers))
    return 0


def cmd_fields(args: argparse.Namespace) -> int:
    """Static cross-check of report fields. No scan, no network, no import of the engine."""
    from lowhunt import fields

    contract = fields.check()
    if getattr(args, "json", False):
        print(json.dumps(contract.as_dict(), ensure_ascii=False, indent=1))
        return 0 if not contract.missing and not contract.unread else 1
    print("%d field(s) produced · %d read as stats · %d intentionally unread"
          % (len(contract.produced), len(contract.read), len(fields.INTENTIONAL)))
    if contract.missing:
        print("read but never produced: " + ", ".join(contract.missing))
    if contract.unread:
        print("produced but never read: " + ", ".join(contract.unread))
    if not contract.missing and not contract.unread:
        print("contract clean")
    return 0 if not contract.missing and not contract.unread else 1


def cmd_footprint(args: argparse.Namespace) -> int:
    """Arithmetic about our own noise, from a report that already exists."""
    from lowhunt import footprint

    path = str(getattr(args, "report", "") or "")
    if not path:
        print("error: footprint needs -r REPORT", file=sys.stderr)
        return 2
    measured = footprint.from_file(path)
    lines = footprint.verdict(
        measured,
        page_threshold=getattr(args, "requests_per_page", None),
        rps_threshold=getattr(args, "requests_per_second", None))
    if getattr(args, "json", False):
        print(json.dumps({"footprint": measured.as_dict(), "verdict": lines},
                         ensure_ascii=False, indent=1))
        return 0
    print("requests %d · pages %d · checks %d · %.1fs · findings %d"
          % (measured.requests, measured.pages, measured.checks_run,
             measured.elapsed_s, measured.findings))
    for line in lines:
        print("  " + line)
    if measured.missing:
        print("  not measured: " + ", ".join(measured.missing))
    return 0


def cmd_shot(args: argparse.Namespace) -> int:
    """One screenshot, with the hash that makes it evidence."""
    import pathlib

    from lowhunt import shots

    url = str(getattr(args, "url", "") or "")
    if not url:
        print("error: shot needs -u URL", file=sys.stderr)
        return 2
    dest = str(getattr(args, "output", "") or "")
    if not dest:
        dest = "reports/shots/%s.png" % url.replace("/", "_").replace(":", "")[-40:]
    shot = shots.capture(url, pathlib.Path(dest),
                         insecure=bool(getattr(args, "insecure", False)))
    if getattr(args, "json", False):
        print(json.dumps(shot.as_dict(), ensure_ascii=False, indent=1))
        return 0 if shot.ok else 1
    if not shot.ok:
        print("failed: " + shot.reason, file=sys.stderr)
        return 1
    print("%s  %d bytes  sha256 %s…" % (shot.path, shot.bytes, shot.sha256[:16]))
    return 0


def cmd_subdomains(args: argparse.Namespace) -> int:
    """Certificate transparency, no key required. Names only - no probing here."""
    from lowhunt import ct

    domain = str(getattr(args, "domain", "") or "").strip()
    if not domain:
        print("error: subdomains needs -d DOMAIN", file=sys.stderr)
        return 2
    names = ct.query(domain, timeout=float(getattr(args, "timeout", 20.0) or 20.0))
    limit = int(getattr(args, "limit", 200) or 200)
    names = names[:limit]
    if getattr(args, "json", False):
        print(json.dumps(names, ensure_ascii=False, indent=1))
        return 0
    if not names:
        print("nothing found for %s (crt.sh may be unreachable)" % domain)
        return 0
    for name in names:
        print(name)
    print("%d name(s) for %s" % (len(names), domain))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Ask the environment, print the evidence, never guess."""
    from lowhunt import doctor

    rows = doctor.run()
    summary = doctor.summary(rows)
    if getattr(args, "json", False):
        print(json.dumps({"probes": [row.as_dict() for row in rows],
                          "summary": summary}, ensure_ascii=False, indent=1))
    else:
        for row in rows:
            mark = "OK  " if row.ok else ("FAIL" if row.required else "N/A ")
            print("%s %-10s %s" % (mark, row.name, row.detail[:96]))
            if not row.ok:
                print("           matters: " + row.matters)
        print("")
        print("%d available · %d unavailable · %d required missing"
              % (summary["available"], summary["unavailable"],
                 len(summary["missing_required"])))
    return 1 if summary["missing_required"] else 0


def cmd_history(args: argparse.Namespace) -> int:
    """Three literal questions about the store: stale, new, regressed."""
    from lowhunt import history, store

    action = str(getattr(args, "action", "summary") or "summary")
    conn = store.connect(getattr(args, "store", "") or None)
    try:
        if action == "summary":
            result = history.summary(conn, days=int(getattr(args, "days", 30) or 30))
            if getattr(args, "json", False):
                print(json.dumps(result, ensure_ascii=False, indent=1))
            else:
                print("open > %d days  %d" % (result["days"], result["stale"]))
                print("new in 7 days   %d" % result["new"])
                print("reopened        %d" % result["regressed"])
            return 0
        limit = int(getattr(args, "limit", 50) or 50)
        if action == "stale":
            rows = history.stale(conn, int(getattr(args, "days", 30) or 30), limit=limit)
        elif action == "new":
            rows = history.recent(conn, int(getattr(args, "days", 30) or 30), limit=limit)
        else:
            rows = history.regressed(conn, limit=limit)
        if getattr(args, "json", False):
            print(json.dumps([row.as_dict() for row in rows], ensure_ascii=False, indent=1))
            return 0
        if not rows:
            print("nothing")
            return 0
        for row in rows:
            print("%-8s %-14s %-7s %3dd  %s"
                  % (row.severity, row.check_id, row.status, row.age_days,
                     (row.url or "")[:80]))
        return 0
    finally:
        conn.close()


def cmd_pack(args: argparse.Namespace) -> int:
    """Write or verify an evidence package. Verify never re-runs anything."""
    from lowhunt import evidence

    verifying = getattr(args, "verify", None)
    if verifying:
        result = evidence.verify(verifying)
        if getattr(args, "json", False):
            print(json.dumps(result, ensure_ascii=False, indent=1))
        else:
            print("verified %d file(s) · findings %s"
                  % (result["checked"], result.get("findings")))
            for problem in result["problems"]:
                print("  " + problem)
        return 0 if result["ok"] else 1
    report = str(getattr(args, "report", "") or "")
    if not report:
        print("error: pack needs -r REPORT (or --verify DIR)", file=sys.stderr)
        return 2
    out = str(getattr(args, "output", "") or "") or (report.rsplit(".", 1)[0] + "-pack")
    manifest = evidence.pack(report, out)
    if getattr(args, "json", False):
        print(json.dumps(manifest, ensure_ascii=False, indent=1))
        return 0
    print("packed %d finding(s) into %s" % (manifest["findings"], out))
    print("   source %s · %s…" % (manifest["source"]["bytes"],
                                  manifest["source"]["sha256"][:16]))
    print("   verify: lowhunt pack --verify " + out)
    return 0


def cmd_apk(args: argparse.Namespace) -> int:
    """Read an APK offline. Nothing is installed, nothing is executed."""
    from lowhunt import apk

    path = str(getattr(args, "file", "") or "")
    if not path:
        print("error: apk needs -f PATH", file=sys.stderr)
        return 2
    report = apk.analyse(path)
    if getattr(args, "json", False):
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=1))
        return 0
    print("%s · %d manifest string(s)" % (report.path, report.strings))
    if report.permissions:
        print("permissions  " + ", ".join(report.permissions[:12]))
    if report.cleartext:
        print("cleartext    " + ", ".join(report.cleartext[:6]))
    if report.secrets:
        for entry in report.secrets[:6]:
            print("secret       %-16s %s" % (entry["kind"], entry["value"][:60]))
    if report.note:
        print("note         " + report.note)
    return 0


def cmd_cve(args: argparse.Namespace) -> int:
    """Component/version -> recorded CVEs, with the limits stated in the output."""
    from lowhunt import cvecheck

    pairs = list(getattr(args, "tech", None) or [])
    if not pairs:
        print("error: cve needs at least one --tech NAME/VERSION", file=sys.stderr)
        return 2
    results = []
    for pair in pairs:
        name, _, version = pair.partition("/")
        results.append(cvecheck.lookup(name.strip(), version.strip()))
    if getattr(args, "json", False):
        print(json.dumps([row.as_dict() for row in results], ensure_ascii=False, indent=1))
        return 0
    for row in results:
        print(cvecheck.explain(row))
        for entry in row.exact:
            print("   %-16s recorded %-10s cvss %.1f epss %.2f%s"
                  % (entry.cve, entry.range, entry.cvss, entry.epss,
                     " verified" if entry.verified else ""))
    print("note: the index records single versions, not affected ranges; "
          "'*' rows are counted, never attributed to a build")
    return 0


def cmd_service(args: argparse.Namespace) -> int:
    """One native handshake against a service that does not speak HTTP."""
    import asyncio

    from lowhunt import rawservice

    raw = str(getattr(args, "url", "") or "").strip()
    if not raw:
        print("error: service needs HOST:PORT", file=sys.stderr)
        return 2
    host, _, port_text = raw.partition(":")
    host = host.replace("http://", "").replace("https://", "").strip("/")
    service = str(getattr(args, "service", "redis") or "redis")
    default_port = 6379 if service == "redis" else 11211
    port = int(port_text) if port_text.isdigit() else default_port
    verdict = asyncio.run(rawservice.probe(
        host, port, service, timeout=float(getattr(args, "timeout", 3.0) or 3.0)))
    if getattr(args, "json", False):
        print(json.dumps(verdict.as_dict(), ensure_ascii=False, indent=1))
        return 0
    print("%s:%d %s -> %s" % (host, port, service, verdict.state))
    if verdict.evidence:
        print("   " + verdict.evidence.replace("\r\n", " | ")[:140])
    return 0 if verdict.state != "closed" else 1


def cmd_ports(args: argparse.Namespace) -> int:
    """Probe a host's TCP ports. Open ports are facts; service names need a banner."""
    import asyncio
    from urllib.parse import urlsplit

    from lowhunt import ports as portscan

    raw = str(getattr(args, "url", "") or "").strip()
    host = raw
    if "//" in raw:
        host = urlsplit(raw).hostname or raw
    elif "/" in raw:
        host = raw.split("/", 1)[0]
    if not host:
        print("error: ports needs a host", file=sys.stderr)
        return 2
    wanted = portscan.parse_ports(getattr(args, "ports", "") or "")
    found = asyncio.run(portscan.scan(
        host, wanted,
        timeout=float(getattr(args, "timeout", 1.5) or 1.5),
        concurrency=int(getattr(args, "concurrency", 64) or 64)))
    if getattr(args, "json", False):
        print(json.dumps([probe.as_dict() for probe in found], ensure_ascii=False,
                         indent=1))
        return 0
    if not found:
        print("no open port in the %d probed" % len(wanted))
        return 0
    for probe in found:
        label = probe.service or "unknown"
        suffix = "" if probe.how != "port" else " (inferred from port)"
        print("%-6d %-14s%s" % (probe.port, label, suffix))
        if probe.banner:
            print("       " + probe.banner.replace("\n", " ")[:100])
    print("%d open of %d probed" % (len(found), len(wanted)))
    return 0


def cmd_compliance(args: argparse.Namespace) -> int:
    from lowhunt import compliance

    try:
        data = compliance.load_report(args.report)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = compliance.findings_from_report(data)
    checks_run = [f.check_id for f in findings]
    summary = compliance.compliance_summary(findings, checks_run=checks_run)
    text = (json.dumps(summary, indent=2, ensure_ascii=False)
            if args.format == "json" else compliance.render_markdown(summary))
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"compliance written to {args.output}", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_cbom(args: argparse.Namespace) -> int:
    from lowhunt import cbom

    try:
        doc = cbom.collect(args.target, timeout=args.timeout)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = (json.dumps(doc, indent=2, ensure_ascii=False)
            if args.format == "json" else cbom.render_markdown(doc))
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"cbom written to {args.output}", file=sys.stderr)
    else:
        print(text)
    return 0


def cmd_safety(args: argparse.Namespace) -> int:
    from lowhunt import safety
    from lowhunt.registry import discover

    counts = safety.distribution(discover())
    if args.format == "json":
        print(json.dumps(counts, indent=2))
    else:
        print(safety.render_report(discover()))
    return 0


def cmd_baseline(args: argparse.Namespace) -> int:
    from lowhunt import baseline as baseline_mod
    from lowhunt.compliance import findings_from_report, load_report

    action = args.baseline_action
    try:
        if action == "create":
            base = baseline_mod.create_from_report(
                args.report, args.output, ttl_days=args.ttl_days, reason=args.reason
            )
            print(f"baseline: {len(base.rules)} rule(s) written to {args.output}"
                  f"{' (expire in %d days)' % args.ttl_days if args.ttl_days > 0 else ''}")
            return 0
        if action == "list":
            base = baseline_mod.Baseline.load(args.baseline)
            if args.format == "json":
                print(json.dumps(base.as_dict(), indent=2, ensure_ascii=False))
            else:
                print(baseline_mod.render_markdown(base))
            return 0
        if action == "check":
            data = load_report(args.report)
            base = baseline_mod.Baseline.load(args.baseline)
            findings = findings_from_report(data)
            active, suppressed, expired = baseline_mod.partition(findings, base)
            payload = {
                "active": len(active),
                "suppressed": len(suppressed),
                "expired_rules": [r.fingerprint for r in expired],
                "active_findings": [f.as_dict(include_evidence=False) for f in active],
            }
            if args.format == "json":
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            elif args.format == "markdown":
                lines = [
                    "# Baseline check",
                    "",
                    f"Active: **{len(active)}** · Suppressed: **{len(suppressed)}** · "
                    f"Expired rules: **{len(expired)}**",
                ]
                for f in active:
                    lines.append(f"- `{f.fingerprint}` {f.check_id} [{f.severity.name.lower()}] {f.url}")
                print("\n".join(lines))
            else:
                print(f"active: {len(active)} · suppressed: {len(suppressed)} · "
                      f"expired rules: {len(expired)}")
                for rule in expired:
                    print(f"  expired: {rule.fingerprint} ({rule.expires_at})")
                for f in active:
                    print(f"  new/active: {f.check_id} [{f.severity.name.lower()}] {f.url}")
            threshold = (Severity.parse(args.fail_on_new)
                         if args.fail_on_new != "none" else None)
            return 1 if baseline_mod.exceeds(threshold, active) else 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


def cmd_diff(args: argparse.Namespace) -> int:
    from lowhunt.diff import diff_files

    try:
        diff = diff_files(args.baseline, args.current)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        text = diff.to_json()
    elif args.format == "markdown":
        text = diff.render_markdown()
    else:
        text = diff.render_console()

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"diff written to {args.output}", file=sys.stderr)
    else:
        print(text)

    if args.fail_on_new != "none":
        if diff.exceeds(Severity.parse(args.fail_on_new)):
            return 1
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from lowhunt.webui import serve

    return serve(
        host=args.host,
        port=args.port,
        output_dir=args.output,
        open_browser=not args.no_open,
        lang=args.lang,
        token=getattr(args, "token", "") or "",
    )


def _print_pdf(result, out_dir: str, stem: str) -> tuple[str, str | None]:
    """Print the HTML report to PDF with headless Chrome/Edge (yawast's trick).

    The HTML is written to a temp file first because ``--print-to-pdf`` wants a
    URL, and a file:// URL of the real artifact also leaves the HTML behind for
    anyone who wants it. No browser is a clean error, not a silent skip.
    """
    import os
    import subprocess
    import tempfile

    from lowhunt.browser.chrome import BrowserUnavailable, find_chrome
    from lowhunt.report.html import HtmlReporter

    try:
        binary = find_chrome(None)
    except Exception as exc:  # noqa: BLE001
        return "", f"browser lookup failed: {exc}"
    if not binary:
        return "", ("PDF needs Chrome or Edge for headless printing; none found "
                    "(set CHROME_PATH or install Edge/Chrome)")
    os.makedirs(out_dir, exist_ok=True)
    html_path = os.path.join(out_dir, stem + ".pdf.html")
    try:
        with open(html_path, "w", encoding="utf-8", newline="") as fh:
            fh.write(HtmlReporter(include_evidence=True).render(result))
    except OSError as exc:
        return "", f"could not write temporary HTML: {exc}"
    pdf_path = os.path.join(out_dir, stem + ".pdf")
    url = "file:///" + html_path.replace("\\", "/").lstrip("/")
    command = [
        binary, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
        f"--print-to-pdf={pdf_path}", url,
    ]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=90,
                              check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "", f"headless print failed: {exc}"
    if not os.path.exists(pdf_path) or os.path.getsize(pdf_path) == 0:
        detail = (done.stderr or done.stdout or "").strip()[-200:]
        return "", f"headless print produced no PDF" + (f": {detail}" if detail else "")
    os.unlink(html_path)
    return pdf_path, None


def cmd_report(args: argparse.Namespace) -> int:
    """Re-render a saved JSON report into other formats, offline."""
    import os

    from lowhunt.report import available, write_all
    from lowhunt.report import reload as reload_mod
    from lowhunt.report.console import ConsoleReporter

    try:
        result = reload_mod.load(args.report)
        reload_mod.apply_filters(
            result,
            min_severity=getattr(args, "min_severity", None),
            min_confidence=getattr(args, "min_confidence", None),
            min_proof=getattr(args, "min_proof", None),
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    formats = [f.strip().lower() for f in (args.format or "").split(",") if f.strip()]
    if not formats:
        print("error: no output format given", file=sys.stderr)
        return 2
    known = set(available()) | {"pdf"}
    unknown = [f for f in formats if f not in known]
    if unknown:
        print(
            f"error: unknown format(s): {', '.join(unknown)} "
            f"(choose from {', '.join(sorted(known))})",
            file=sys.stderr,
        )
        return 2

    source = os.path.abspath(args.report)
    out_dir = os.path.abspath(args.output) if args.output else os.path.dirname(source)
    stem = os.path.splitext(os.path.basename(source))[0]
    # Writing json back into the same directory would overwrite the input; use a
    # distinct stem for that one case instead of refusing a legitimate request.
    write_stem = stem
    if "json" in formats and out_dir == os.path.dirname(source):
        write_stem = stem + "-rerendered"

    try:
        written = write_all(result, [f for f in formats if f != "pdf"], out_dir, write_stem)
    except Exception as exc:  # noqa: BLE001 - report the reason, not a traceback
        print(f"error: could not write report: {exc}", file=sys.stderr)
        return 2
    if "pdf" in formats:
        pdf_path, error = _print_pdf(result, out_dir, write_stem)
        if error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        written.append(pdf_path)
    for path in written:
        print(path)
    if getattr(args, "print_console", False):
        print(ConsoleReporter(include_evidence=False).render(result))
    return 0


__all__ = [
    "cmd_ui",
    "cmd_diff",
    "cmd_explain",
    "cmd_formats",
    "cmd_init",
    "cmd_list_checks",
    "cmd_kb",
    "cmd_db",
    "cmd_scan",
    "cmd_report",
]
