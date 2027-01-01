"""Run every WSTG family and fail if any of them drops below its floor.

The per-family runner already exits 1 when a defect is missed. What was missing is
the thing a CI job calls: one command, every family, the right flags (login,
identities, TLS), and a summary that says which family went red.

    python tools/lab/gate.py            # all eleven families
    python tools/lab/gate.py --json     # machine-readable summary for a pipeline

Exit code is 1 when any family misses, so this can be a required check.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys

#: The coverage report needs to import lowhunt; the gate is often run from tools/lab.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
RUNNER = pathlib.Path(__file__).resolve().parent / "run.py"
PY = sys.executable or "python"

#: family -> extra flags its lab needs
FAMILIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("SESS", ()),
    ("CONF", ()),
    ("ERRH", ()),
    ("INFO", ()),
    ("CLNT", ()),
    #: aggressive for the XML entity row, timing for the blind-injection row
    ("INPV", ("--aggressive", "--timing")),
    #: aggressive only: the upload probe writes, and a second plain pass would
    #: report the same family as failed for a row it is not allowed to run
    ("BUSL", ("--aggressive",)),
    ("APIT", ()),
    ("EXP", ()),
    ("ATHN", ("--auth",)),
    ("ATHZ", ("--identities",)),
    ("CRYP", ("--tls",)),
)

RECALL = re.compile(r"recall (\d+)%")


def run_one(code: str, extra: tuple[str, ...]) -> dict:
    proc = subprocess.run(
        [PY, str(RUNNER), code, *extra],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    head = output.strip().splitlines()[0] if output.strip() else "(no output)"
    match = RECALL.search(output)
    return {
        "family": code,
        "ok": proc.returncode == 0,
        "recall": int(match.group(1)) if match else 0,
        "line": head,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="gate every WSTG family")
    parser.add_argument("--json", action="store_true", help="print a JSON summary")
    args = parser.parse_args(argv)

    results = [run_one(code, extra) for code, extra in FAMILIES]
    if args.json:
        print(json.dumps({"families": results}, ensure_ascii=False, indent=2))
        return 0 if all(item["ok"] for item in results) else 1

    width = max(len(item["family"]) for item in results)
    for item in results:
        print(("%-4s  %-*s  %s") % ("PASS" if item["ok"] else "FAIL", width,
                                    item["family"], item["line"]))
    failed = [item["family"] for item in results if not item["ok"]]
    try:
        from coverage import report as coverage_report

        cover = coverage_report()
        print("")
        print(("coverage  %d handwritten · %d in lab · %d not applicable · %d dynamic"
               " · %d uncovered")
              % (cover["handwritten"], cover["in_lab"], cover["not_applicable"],
                 cover["dynamic"], cover["uncovered"]))
        if cover["uncovered_ids"]:
            print("          uncovered: " + ", ".join(cover["uncovered_ids"][:12]))
    except Exception as error:  # noqa: BLE001 - the gate result must not depend on it
        print("")
        print("coverage unavailable: %s" % error)
    print("\n%d/%d families at 100%%" % (len(results) - len(failed), len(results)))
    if failed:
        print("missed: " + ", ".join(failed))
    else:
        print("all families green")
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
