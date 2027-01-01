"""The CI templates must be pipelines, not reminders (roadmap D3).

They were three files whose header said "template only; nothing runs it yet".
These tests keep them honest in the only way a repository can: parse them, and
require that every one of them actually calls the gates this project depends on.
"""

from __future__ import annotations

import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CI = ROOT / "ci"

GATES = ("run.py lint", "tools/check_signatures.py", "tools/lab/gate.py",
         "pytest tests")
SCAN = ("--fail-on", "sarif")


def test_gitlab_template_parses_and_gates():
    data = yaml.safe_load((CI / "gitlab-ci.job.yml.template").read_text(encoding="utf-8"))
    assert set(data["stages"]) == {"verify", "scan"}
    gates = "\n".join(data["verify"]["script"])
    for needle in GATES:
        assert needle in gates, needle
    scan = "\n".join(data["scan"]["script"])
    for needle in SCAN:
        assert needle in scan, needle
    assert data["scan"]["rules"] == [{"if": "$TARGET"}]


def test_azure_template_parses_and_gates():
    text = (CI / "azure-pipelines.yml.template").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    steps = [step for stage in data["stages"] for job in stage["jobs"]
             for step in job["steps"]]
    body = "\n".join(str(step.get("script", "")) for step in steps)
    for needle in GATES + SCAN:
        assert needle in body, needle


def test_jenkins_template_is_balanced_and_gates():
    text = (CI / "Jenkinsfile.template").read_text(encoding="utf-8")
    assert text.count("{") == text.count("}")
    assert "stage(\"verify\")" in text and "stage(\"scan\")" in text
    for needle in GATES + SCAN:
        assert needle in text, needle
