"""Load and memory benchmark against a local fixture.

Answers the questions the README has no numbers for: what happens at
concurrency 40, how much memory a 300-page crawl retains, and where the wall is.

    python examples/hostile_site.py --port 8910 &
    python tools/bench.py --url http://127.0.0.1:8910 --pages 50 --rounds 3

Reports wall clock, requests/second, peak RSS delta, and cache behaviour. It does
not assert anything - it prints, so the numbers can go in a README or a
regression log.
"""

from __future__ import annotations

import argparse
import asyncio
import gc
import json
import os
import statistics
import sys
import time
import tracemalloc

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from lowhunt.config import ScanConfig  # noqa: E402
from lowhunt.engine import ScanEngine  # noqa: E402
from lowhunt.registry import select  # noqa: E402


def _rss_kb() -> int:
    """Resident set size in KiB, portable enough for a benchmark."""
    try:
        import psutil
        return int(psutil.Process().memory_info().rss / 1024)
    except ImportError:
        pass
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


async def run_once(url: str, pages: int, concurrency: int, rate: float) -> dict:
    config = ScanConfig(
        targets=[url],
        concurrency=concurrency,
        rate=rate,
        max_pages=pages,
        max_depth=4,
        min_severity="info",
        formats=[],
        timeout=10,
    )
    checks = select(config)
    engine = ScanEngine(config, checks=checks)

    gc.collect()
    before = _rss_kb()
    tracemalloc.start()
    started = time.perf_counter()

    result = await engine.scan(url)

    elapsed = time.perf_counter() - started
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    after = _rss_kb()

    return {
        "elapsed": elapsed,
        "requests": result.stats.requests,
        "pages": result.stats.pages,
        "findings": len(result.findings),
        "errors": result.stats.check_errors,
        "backpressure": result.stats.backpressure,
        "cached": result.stats.cached,
        "coalesced": result.stats.coalesced,
        "rss_delta_mb": (after - before) / 1024,
        "peak_traced_mb": peak / 1024 / 1024,
    }


async def main_async(args) -> int:
    print(f"benchmark: {args.url}")
    print(f"  pages={args.pages} concurrency={args.concurrency} rate={args.rate}")
    print()

    runs = []
    for index in range(args.rounds):
        metrics = await run_once(args.url, args.pages, args.concurrency, args.rate)
        runs.append(metrics)
        print(
            f"  round {index + 1}: {metrics['elapsed']:.2f}s · "
            f"{metrics['requests']} req · {metrics['pages']} pages · "
            f"{metrics['findings']} findings · {metrics['errors']} errors · "
            f"rss +{metrics['rss_delta_mb']:.1f} MiB · "
            f"peak {metrics['peak_traced_mb']:.1f} MiB"
        )

    if len(runs) > 1:
        times = [r["elapsed"] for r in runs]
        print()
        print(f"  elapsed: min={min(times):.2f}s median={statistics.median(times):.2f}s "
              f"max={max(times):.2f}s")

    last = runs[-1]
    if last["elapsed"] > 0:
        print(f"  throughput: {last['requests'] / last['elapsed']:.1f} req/s")
    print(f"  cache hits={last['cached']} coalesced={last['coalesced']} "
          f"backpressure={last['backpressure']}")

    if last["errors"]:
        print(f"\n  !! {last['errors']} check error(s) - this is a failure, not a slow run")
        return 1
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="lowhunt benchmark")
    parser.add_argument("--url", default="http://127.0.0.1:8910")
    parser.add_argument("--pages", type=int, default=50)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--rate", type=float, default=0)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--json", action="store_true",
                        help="one machine-readable object on stdout (for the perf gate)")
    args = parser.parse_args()
    if not args.json:
        return asyncio.run(main_async(args))

    # A gate has to read numbers, not parse prose: same measurement, different
    # surface. Only the last round is emitted - the earlier ones warm the cache.
    async def run_json() -> int:
        metrics = None
        for _ in range(max(1, args.rounds)):
            metrics = await run_once(args.url, args.pages, args.concurrency, args.rate)
        print(json.dumps(metrics, sort_keys=True))
        return 1 if metrics and metrics["errors"] else 0

    return asyncio.run(run_json())


if __name__ == "__main__":
    raise SystemExit(main())
