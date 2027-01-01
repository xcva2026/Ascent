"""Backend contract: the same assertions, whichever console answers.

Two backends exist now (lowhunt/webui/server.py and the Go one in work/webui-go).
A test that only knows one of them proves nothing about the other, so the checks
live here as plain HTTP assertions and both backends are driven through them.

    python tools/contract_check.py --base http://127.0.0.1:8808 --target http://127.0.0.1:8900

Exit code 0 means every check passed; 1 lists what did not.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DEFAULT_TIMEOUT = 30.0


class Checker:
    def __init__(self, base: str, target: str = "", timeout: float = DEFAULT_TIMEOUT) -> None:
        self.base = base.rstrip("/")
        self.target = target
        self.timeout = timeout
        self.results: list[tuple[str, bool, str]] = []

    # -- plumbing ---------------------------------------------------------- #

    def request(self, method: str, path: str, body: dict | None = None,
                token: str = "") -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("X-Lowhunt-Token", token)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                try:
                    return resp.status, json.loads(raw)
                except json.JSONDecodeError:
                    return resp.status, {"_raw_len": len(raw)}
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                return exc.code, json.loads(raw)
            except json.JSONDecodeError:
                return exc.code, {}

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        self.results.append((name, bool(condition), detail))

    # -- the contract ------------------------------------------------------ #

    def run(self) -> list[tuple[str, bool, str]]:
        status, meta = self.request("GET", "/api/v1/meta")
        self.check("meta: 200", status == 200, f"status={status}")
        self.check("meta: version", isinstance(meta.get("version"), str) and meta["version"] != "",
                   repr(meta.get("version")))
        self.check("meta: checks > 0", int(meta.get("checks") or 0) > 0, repr(meta.get("checks")))

        status, checks = self.request("GET", "/api/v1/checks")
        self.check("checks: 200", status == 200, f"status={status}")
        self.check("checks: a list", isinstance(checks.get("checks"), list), type(checks).__name__)
        checks = checks.get("checks") or []
        if checks:
            first = checks[0]
            self.check("checks: fields", all(k in first for k in ("id", "name", "severity")),
                       ",".join(sorted(first)))
            self.check("checks: many", len(checks) > 100, str(len(checks)))

        status, history = self.request("GET", "/api/v1/history")
        self.check("history: 200", status == 200, f"status={status}")
        self.check("history: a list", isinstance(history.get("history"), list), type(history).__name__)

        status, payload = self.request("POST", "/api/v1/jobs", {"targets": []})
        self.check("jobs: empty targets rejected", status in (400, 422), f"status={status}")
        self.check("jobs: error body", "error" in payload, json.dumps(payload)[:80])

        status, payload = self.request("GET", "/api/v1/jobs/does-not-exist")
        self.check("jobs: unknown id is 404", status == 404, f"status={status}")

        status, payload = self.request("GET", "/api/v1/history/does-not-exist")
        self.check("history: unknown id is 404", status == 404, f"status={status}")

        status, payload = self.request("GET", "/api/v1/file?path=/etc/passwd")
        self.check("file: outside the output dir is 404", status in (400, 404), f"status={status}")

        status, payload = self.request("GET", "/api/v1/models")
        self.check("models: 200", status == 200, f"status={status}")
        self.check("models: models is a list", isinstance(payload.get("models"), list),
                   json.dumps(payload)[:80])

        if self.target:
            self.run_job_checks()
        return self.results

    def run_job_checks(self) -> None:
        # 200 rps keeps the job inside a CI budget on a loopback fixture. Not 0:
        # "unlimited with concurrency 10" is impolite and both backends reject it.
        status, job = self.request("POST", "/api/v1/jobs",
                                   {"targets": [self.target],
                                    "options": {"profile": "quick", "max_pages": 3,
                                                "rate": 200}})
        self.check("jobs: accepted", status in (200, 202), f"status={status}")
        job_id = str(job.get("id") or "")
        self.check("jobs: returns an id", bool(job_id), repr(job_id))
        if not job_id:
            return

        snapshot: dict = {}
        # A full-catalogue scan is rate-bound (~140s at the default 15 rps), and
        # the Python console ignores "profile" in options, so budget for it.
        for _ in range(120):
            status, snapshot = self.request("GET", f"/api/v1/jobs/{job_id}?since=0")
            if snapshot.get("status") not in ("queued", "running"):
                break
            time.sleep(2.0)
        self.check("job: finished", snapshot.get("status") in ("done", "error", "cancelled"),
                   repr(snapshot.get("status")))
        self.check("job: reports its results", isinstance(snapshot.get("results"), list),
                   type(snapshot.get("results")).__name__)
        self.check("job: events are numbered",
                   all(isinstance(e.get("n"), int) for e in snapshot.get("events") or []),
                   json.dumps(snapshot.get("events"))[:80])

        status, diff = self.request("POST", "/api/v1/diff",
                                    {"baseline": job_id, "current": job_id})
        self.check("diff: same run has no changes", status == 200 and
                   not diff.get("new") and not diff.get("resolved"), f"status={status}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--target", default="", help="a local site to scan for job checks")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    results = Checker(args.base, args.target).run()
    failed = [row for row in results if not row[1]]
    if args.json:
        print(json.dumps([{"check": n, "ok": ok, "detail": d} for n, ok, d in results]))
    else:
        for name, ok, detail in results:
            print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  <- " + detail))
        print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
