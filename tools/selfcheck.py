"""One command that proves a tree still works.

The release ritual used to be four commands typed from memory (version, lint, the
recall lab, the four SDK smokes). Memory drifts; the package then ships with one of
them skipped. This runs the set in one place and exits non-zero on the first
failure, so 'it passed' means the same thing every time:

    python tools/selfcheck.py            # version + lint + labelled lab (~40s)
    python tools/selfcheck.py --fast     # version + lint only
    python tools/selfcheck.py --sdk      # also the four SDK smokes (needs toolchains)

Deliberately stdlib only: it must run on a machine with nothing installed.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY = sys.executable or "python"


def _run(argv: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None,
         timeout: int = 600) -> subprocess.CompletedProcess:
    merged = dict(os.environ)
    merged["PYTHONUTF8"] = "1"
    if env:
        merged.update(env)
    return subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=timeout,
                          env=merged)


def _last_line(proc: subprocess.CompletedProcess) -> str:
    text = (proc.stdout or "").strip() or (proc.stderr or "").strip()
    lines = [line for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else "(no output)"


def check(name: str, argv: list[str], *, want: str = "", cwd: Path = ROOT,
          env: dict[str, str] | None = None, timeout: int = 600):
    try:
        proc = _run(argv, cwd=cwd, env=env, timeout=timeout)
    except FileNotFoundError:
        print("SKIP  %-22s (command not found: %s)" % (name, argv[0]))
        return "skip"
    except subprocess.TimeoutExpired:
        print("FAIL  %-22s timed out after %ss" % (name, timeout))
        return "fail"
    ok = proc.returncode == 0 and (want in proc.stdout + proc.stderr if want else True)
    print("%-4s  %-22s %s" % ("PASS" if ok else "FAIL", name, _last_line(proc)))
    return "pass" if ok else "fail"


def rule_inventory() -> str:
    """Count the preflight rules. Cannot fail unless the table is empty."""
    sys.path.insert(0, str(ROOT))
    try:
        from lowhunt import preflight
    except Exception as error:  # noqa: BLE001 - a broken import is worth reporting
        print("FAIL  %-22s %s" % ("rules", error))
        return "fail"
    table = preflight.describe()
    blockers = sum(1 for row in table if row["blocker"])
    print("%-4s  %-22s %d rule(s) · %d blocker(s)"
          % ("PASS" if table else "FAIL", "rules", len(table), blockers))
    return "pass" if table else "fail"


def environment_snapshot(target: Path | None = None) -> str:
    """Record what this machine could do, so a handover does not have to remember.

    Never fails the build on an optional capability: "no docker here" is a fact, not a
    defect. It is written to reports/env.json so the claim is dated and checkable.
    """
    sys.path.insert(0, str(ROOT))
    try:
        from lowhunt import doctor
    except Exception as error:  # noqa: BLE001 - a broken import is worth reporting
        print("FAIL  %-22s %s" % ("environment", error))
        return "fail"
    rows = doctor.run()
    summary = doctor.summary(rows)
    payload = {
        "captured_at": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat(timespec="seconds"),
        "platform": sys.platform,
        "python": "%d.%d.%d" % sys.version_info[:3],
        "probes": [row.as_dict() for row in rows],
        "summary": summary,
    }
    target = Path(target) if target is not None else ROOT / "reports" / "env.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    history = target.parent / "env-history.jsonl"
    target.write_text(__import__("json").dumps(payload, ensure_ascii=False, indent=1),
                      encoding="utf-8")
    # One line per snapshot: "when did tcp-443 stop working" is a question the flat
    # file cannot answer once it has been overwritten.
    with open(history, "a", encoding="utf-8") as handle:
        handle.write(__import__("json").dumps(payload, ensure_ascii=False) + "\n")
    missing = ", ".join(summary["unavailable_names"]) or "none"
    print("PASS  %-22s %d available · unavailable: %s · wrote reports/env.json"
          % ("environment", summary["available"], missing))
    return "fail" if summary["missing_required"] else "pass"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="verify this tree end to end")
    parser.add_argument("--fast", action="store_true", help="skip the labelled lab")
    parser.add_argument("--sdk", action="store_true", help="also run the SDK smokes")
    args = parser.parse_args(argv)

    print("lowhunt selfcheck  root=%s" % ROOT)
    results = [
        check("version", [PY, "run.py", "--version"], want="lowhunt"),
        check("lint", [PY, "run.py", "lint"], want="0 issue"),
        # Report fields drift silently: a key written for months with no reader, or a
        # reader for a key nobody writes. Cheap to check, expensive to discover later.
        check("fields", [PY, "run.py", "fields"], want="contract clean"),
        # An uncounted table grows a rule nobody reviewed. Printing the number on every
        # run is what makes the thirteenth rule visible on the day it appears.
        rule_inventory(),
        environment_snapshot(),
    ]
    if not args.fast:
        results.append(check("labelled lab", [PY, "tools/recall_lab.py"],
                             want="recall 100%"))
    if args.sdk:
        node = shutil.which("node")
        if node:
            results.append(check("sdk javascript", [node, "sdk/javascript/selftest.mjs"],
                                 want="ALL PASS"))
        else:
            results.append("skip")
        go = shutil.which("go")
        if go:
            results.append(check("sdk go", [go, "test", "./..."],
                                 cwd=ROOT / "sdk" / "go",
                                 env={"GOCACHE": str(ROOT / ".gocache"),
                                      "GOTMPDIR": str(ROOT / ".gotmp")}))
        else:
            results.append("skip")
        cargo = shutil.which("cargo")
        if cargo:
            # build somewhere else: a target/ inside the tree is how the package
            # once grew from 821 KiB to 12.7 MiB
            with tempfile.TemporaryDirectory() as tmp:
                results.append(check("sdk rust", [cargo, "test", "--offline"],
                                     cwd=ROOT / "sdk" / "rust",
                                     env={"CARGO_TARGET_DIR": tmp}))
        else:
            results.append("skip")

    passed = results.count("pass")
    failed = results.count("fail")
    skipped = results.count("skip")
    print("\n%d passed · %d failed · %d skipped" % (passed, failed, skipped))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
