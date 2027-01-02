"""Labeled adjudication eval: does the pipeline reach the right verdict?

The recall lab proves rules fire on planted defects. This harness evaluates the
*judgement layer* on small labeled cases: one page set, the checks under test,
and what a reviewer decided the outcome should be (which check ids must appear,
which must stay quiet). Every case produces a structured verdict - expected,
found, matched - and the runner reports pass@1; `--model` is the seam where a
local Ollama judge scores the same cases, so the model layer can be measured
against the same labels as the rules.

    python tools/ai_eval.py            # run the labeled set (deterministic)
    python tools/ai_eval.py --json     # machine-readable per-case verdicts
    python tools/ai_eval.py --model qwen2.5:7b   # ask Ollama too (if installed)

Exit code 1 when any case disagrees with its label. Cases live in
tools/ai_eval_cases.json; adding one is the eval-set equivalent of planting a
lab defect.
"""

from __future__ import annotations

import argparse
import importlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

CASES = pathlib.Path(__file__).resolve().parent / "ai_eval_cases.json"

#: check id -> (module, class). The case file names ids; this maps them to code.
CASE_CHECKS = {
    "LH-AI-001": ("lowhunt.checks.ai_exposure", "OllamaExposedCheck"),
    "LH-AI-006": ("lowhunt.checks.ai_exposure", "LiteLlmExposedCheck"),
    "LH-AI-007": ("lowhunt.checks.ai_exposure", "McpHttpExposedCheck"),
    "LH-ATH-001": ("lowhunt.checks.server_depth", "LoginNoRateLimitCheck"),
    "LH-SQL-001": ("lowhunt.checks.sqli", "SqlInjectionCheck"),
    "LH-HDR-025": ("lowhunt.checks.server_depth", "CspNonceReuseCheck"),
    "LH-EXPO-001": ("lowhunt.checks.server_depth", "DirectoryListingCheck"),
    "LH-INF-019": ("lowhunt.checks.server_depth", "DebugParameterCheck"),
}


def _snapshot(spec: dict, url: str):
    from lowhunt.headers import Headers
    from lowhunt.snapshot import RequestRecord, Snapshot

    return Snapshot(
        request=RequestRecord(spec.get("method", "GET"), url,
                              body=spec.get("request_body") or None),
        status=int(spec.get("status", 200)),
        headers=Headers(tuple((str(k), str(v)) for k, v in (spec.get("headers") or {}).items())),
        body=str(spec.get("body", "")).encode("utf-8"),
    )


def _observation(url: str, spec: dict):
    from lowhunt.models import Field, Form, Observation

    forms = tuple(
        Form(
            action=str(form.get("action", url)),
            method=str(form.get("method", "post")),
            fields=tuple(
                Field(name=str(f.get("name", "")), type=str(f.get("type", "text")))
                for f in form.get("fields", ())
            ),
        )
        for form in spec.get("forms", ())
    )
    return Observation(
        url=url,
        snapshot=_snapshot(spec, url),
        forms=forms,
        inline_js=tuple(spec.get("inline_js", ())),
    )


class _EvalCtx:
    """Deterministic context: every GET/POST is answered by the case's pages."""

    def __init__(self, responses: dict):
        from lowhunt.config import ScanConfig

        self.responses = responses
        self.config = ScanConfig(targets=["http://h/"], auth={})
        self._claims: dict[str, int] = {}
        self._scratch: dict = {}

    @property
    def budget_left(self) -> int:
        return 200

    @property
    def root(self) -> str:
        return "http://h/"

    def url(self, path: str) -> str:
        return "http://h/" + path.lstrip("/")

    def claim(self, key: str, limit: int) -> bool:
        used = self._claims.get(key, 0)
        if used >= limit:
            return False
        self._claims[key] = used + 1
        return True

    def scratch(self, key: str, factory):
        if key not in self._scratch:
            self._scratch[key] = factory()
        return self._scratch[key]

    async def get(self, url, **kwargs):
        return self.responses.get(url)

    async def post(self, url, **kwargs):
        return self.responses.get(url)


async def _run_case(case: dict) -> dict:
    from lowhunt.checks.base import ObservationCheck
    from lowhunt.models import Target

    checks = []
    for check_id in case.get("checks", ()):
        module_name, class_name = CASE_CHECKS[check_id]
        module = importlib.import_module(module_name)
        checks.append(getattr(module, class_name)())

    pages = case.get("pages", {})
    responses = {url: _snapshot(spec, url) for url, spec in pages.items()}
    for key, spec in (case.get("posts") or {}).items():
        url = key.split(" ", 1)[-1]
        responses[url] = _snapshot(spec, url)
    ctx = _EvalCtx(responses)
    target = Target.parse(case["target"])

    found: set[str] = set()
    observe = case.get("observe") or []
    for check in checks:
        if isinstance(check, ObservationCheck):
            for url in observe:
                for result in await check.run(ctx, _observation(url, pages[url])):
                    found.add(result.check_id)
        else:
            for result in await check.run(ctx, target):
                found.add(result.check_id)

    expected_present = set(case.get("expect_present", ()))
    expected_absent = set(case.get("expect_absent", ()))
    matched = expected_present <= found and not (expected_absent & found)
    return {
        "case": case["name"],
        "expected_present": sorted(expected_present),
        "expected_absent": sorted(expected_absent),
        "found": sorted(found),
        "matched": matched,
    }


async def run_eval(cases: list[dict]) -> dict:
    verdicts = [await _run_case(case) for case in cases]
    passed = sum(1 for v in verdicts if v["matched"])
    return {
        "cases": len(verdicts),
        "passed": passed,
        "pass_rate": round(passed / len(verdicts), 3) if verdicts else 1.0,
        "verdicts": verdicts,
    }


def main(argv: list[str] | None = None) -> int:
    import asyncio

    parser = argparse.ArgumentParser(description="labeled adjudication eval")
    parser.add_argument("--json", action="store_true", help="print per-case verdicts")
    parser.add_argument("--model", default="", metavar="NAME",
                        help="seam for a local Ollama judge (rules layer only today)")
    args = parser.parse_args(argv)

    loaded = json.loads(CASES.read_text(encoding="utf-8"))
    cases = loaded["cases"] if isinstance(loaded, dict) else loaded
    summary = asyncio.run(run_eval(cases))
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        print("ai_eval · cases %d · passed %d · pass@1 %.0f%%"
              % (summary["cases"], summary["passed"], 100 * summary["pass_rate"]))
        for v in summary["verdicts"]:
            if not v["matched"]:
                print("  MISS %s: expected %s, found %s"
                      % (v["case"], v["expected_present"], v["found"]))
    return 0 if summary["passed"] == summary["cases"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
