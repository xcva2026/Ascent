"""Performance gate (roadmap D5): stable counters first, wall clock behind a flag.

A benchmark that fails on a busy machine teaches people to ignore it, so this
gate splits the two kinds of number:

* requests / pages / findings are deterministic for a fixed fixture - a change
  there is a real behaviour change, and the gate fails at 5%;
* elapsed is only compared with --with-time (20%), because a shared CI runner
  can double the wall clock without anything in the scanner changing.

    python tools/bench_gate.py                 # compare against the baseline
    python tools/bench_gate.py --write         # record the current numbers
    python tools/bench_gate.py --with-time     # also gate elapsed

The fixture is started and stopped by the gate itself: a perf gate that needs a
server someone else started is a gate nobody runs.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import socket
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE = pathlib.Path(__file__).resolve().parent / "bench_baseline.json"
FIXTURE = ROOT / "examples" / "vulnerable_site.py"

#: counters that must not move without a deliberate change
COUNTERS = ("requests", "pages", "findings")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(port: int, seconds: float = 15.0) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.1)
    return False


def measure(pages: int) -> dict:
    port = free_port()
    server = subprocess.Popen(
        [sys.executable, str(FIXTURE), "--port", str(port)],
        cwd=str(ROOT), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        if not wait_for(port):
            raise SystemExit("fixture did not come up on port %d" % port)
        proc = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "bench.py"),
             "--url", "http://127.0.0.1:%d" % port,
             "--pages", str(pages), "--rounds", "1", "--rate", "200", "--json"],
            cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=300,
        )
        if proc.returncode != 0:
            raise SystemExit("bench failed: %s" % (proc.stdout + proc.stderr)[-600:])
        return json.loads(proc.stdout.strip().splitlines()[-1])
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


def compare(current: dict, baseline: dict, with_time: bool) -> list[str]:
    problems = []
    for name in COUNTERS:
        was = baseline.get(name)
        now = current.get(name)
        if was in (None, 0) or now is None:
            continue
        drift = abs(now - was) / was
        if drift > 0.05:
            problems.append("%s %s -> %s (%.0f%%)" % (name, was, now, drift * 100))
    if with_time:
        was = baseline.get("elapsed") or 0
        now = current.get("elapsed") or 0
        if was and abs(now - was) / was > 0.20:
            problems.append("elapsed %.2fs -> %.2fs (>20%%)" % (was, now))
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="performance gate")
    parser.add_argument("--pages", type=int, default=12)
    parser.add_argument("--write", action="store_true", help="record the baseline")
    parser.add_argument("--with-time", action="store_true",
                        help="also fail when wall clock drifts more than 20%%")
    args = parser.parse_args(argv)

    current = measure(args.pages)
    if args.write:
        payload = {name: current.get(name) for name in COUNTERS}
        payload["elapsed"] = round(current.get("elapsed", 0.0), 3)
        BASELINE.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10),
                            encoding="utf-8")
        print("baseline written: %s" % BASELINE)
        print(json.dumps(payload, sort_keys=True))
        return 0

    if not BASELINE.exists():
        print("no baseline at %s; run --write first" % BASELINE, file=sys.stderr)
        return 2
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    problems = compare(current, baseline, args.with_time)
    for problem in problems:
        print("drift: %s" % problem, file=sys.stderr)
    if problems:
        print("%d perf drift(s)" % len(problems), file=sys.stderr)
        return 1
    print("perf gate ok · %d req · %d pages · %d findings · %.2fs"
          % (current["requests"], current["pages"], current["findings"],
             current["elapsed"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
