"""Deterministic benchmark against the bundled fixture site.

The recall lab proves each rule fires on a planted defect. This harness answers
the other half of the question: on one fixed, realistic page set, does the
scanner find the expected set of issues without inventing new ones? It starts
the example site on an ephemeral port, runs a quick scan, and compares the
check ids against ``tools/benchmark_golden.json``.

    python tools/benchmark.py            # compare against the golden set
    python tools/benchmark.py --update   # rewrite the golden set from this run
    python tools/benchmark.py --json     # machine-readable summary

Exit code 1 when an expected check is missing or an unexpected medium+ finding
appears. Extra info/low findings are reported but do not fail: a new hardening
rule should be reviewed, not treated as a regression.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import pathlib
import sys
import threading
from http.server import ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

GOLDEN = pathlib.Path(__file__).resolve().parent / "benchmark_golden.json"
SITE = ROOT / "examples" / "vulnerable_site.py"


def _load_site_handler():
    spec = importlib.util.spec_from_file_location("benchmark_site", SITE)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load " + str(SITE))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Handler


def _scan(site: str) -> list[dict]:
    from lowhunt.config import ScanConfig
    from lowhunt.engine import ScanEngine
    from lowhunt.registry import select

    config = ScanConfig(
        targets=[site], profile="quick", rate=0, concurrency=2,
        max_pages=12, max_depth=2, min_severity="info", formats=[],
    )
    engine = ScanEngine(config, checks=select(config))
    loop = asyncio.new_event_loop()
    # The fixture server closes connections abruptly on shutdown; the proactor
    # transport logs that as an unhandled callback error, which is noise here.
    loop.set_exception_handler(lambda _loop, _context: None)
    try:
        result = loop.run_until_complete(engine.scan(site))
    finally:
        loop.close()
    return [
        {"check": f.check_id, "severity": f.severity.name.lower(), "url": f.url}
        for f in result.findings
    ]


def _load_golden() -> dict:
    if not GOLDEN.is_file():
        return {"expected": [], "allowed_extra": []}
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def _compare(findings: list[dict], golden: dict) -> dict:
    expected = set(golden.get("expected") or ())
    allowed = set(golden.get("allowed_extra") or ())
    found = {item["check"] for item in findings}
    missing = sorted(expected - found)
    unexpected = sorted(found - expected - allowed)
    high_unexpected = sorted({
        item["check"] for item in findings
        if item["check"] in unexpected and item["severity"] in ("medium", "high", "critical")
    })
    recall = (len(expected & found) / len(expected)) if expected else 1.0
    precision = (len(expected & found) / len(found)) if found else 1.0
    return {
        "expected": len(expected),
        "found_checks": len(found),
        "findings": len(findings),
        "recall": round(recall, 3),
        "precision": round(precision, 3),
        "missing": missing,
        "unexpected": unexpected,
        "unexpected_medium_plus": high_unexpected,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="deterministic fixture benchmark")
    parser.add_argument("--update", action="store_true", help="rewrite the golden set")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    handler = _load_site_handler()
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    site = f"http://{host}:{port}"
    try:
        findings = _scan(site)
    finally:
        server.shutdown()
        server.server_close()

    if args.update:
        expected = sorted({item["check"] for item in findings})
        GOLDEN.write_text(
            json.dumps({"expected": expected, "allowed_extra": []}, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"golden updated: {len(expected)} checks -> {GOLDEN.name}")
        return 0

    golden = _load_golden()
    if not golden.get("expected"):
        print("no golden set yet; run: python tools/benchmark.py --update")
        return 2
    summary = _compare(findings, golden)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print(
            "benchmark · checks %d · findings %d · recall %.0f%% · precision %.0f%%"
            % (summary["expected"], summary["findings"], 100 * summary["recall"],
               100 * summary["precision"])
        )
        if summary["missing"]:
            print("  missing: " + ", ".join(summary["missing"]))
        if summary["unexpected"]:
            print("  unexpected: " + ", ".join(summary["unexpected"]))
        if summary["unexpected_medium_plus"]:
            print("  unexpected medium+: " + ", ".join(summary["unexpected_medium_plus"]))
    failed = bool(summary["missing"] or summary["unexpected_medium_plus"])
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
