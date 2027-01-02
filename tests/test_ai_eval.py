"""The labeled adjudication set must stay at 100%.

tools/ai_eval_cases.json is the eval set; this test is what keeps it honest -
if a rule change makes the pipeline disagree with a reviewer's label, the suite
fails here before the number can rot quietly.
"""

from __future__ import annotations

import asyncio
import json
import pathlib

from tools.ai_eval import CASES, run_eval


def _cases() -> list[dict]:
    loaded = json.loads(CASES.read_text(encoding="utf-8"))
    return loaded["cases"] if isinstance(loaded, dict) else loaded


def test_eval_cases_file_exists_and_has_labels():
    cases = _cases()
    assert len(cases) >= 8, "the labeled set keeps shrinking"
    for case in cases:
        assert case.get("name"), case
        assert case.get("expect_present") or case.get("expect_absent"), case["name"]


def test_labeled_set_passes_at_full_rate():
    summary = asyncio.run(run_eval(_cases()))
    assert summary["pass_rate"] == 1.0, summary["verdicts"]
    misses = [v["case"] for v in summary["verdicts"] if not v["matched"]]
    assert misses == []
    assert pathlib.Path(CASES).is_file()
