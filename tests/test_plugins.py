"""Third-party checks load without touching the package (roadmap D2).

The registry has two doors for plugins: an installed distribution entry point
(group lowhunt.checks) and the LOWHUNT_PLUGINS environment variable, which is
what an unpacked checkout needs. Each test runs in a subprocess on purpose -
registering a plugin mutates a process-global registry, and the 8,384-check
counts elsewhere in this suite must not depend on test order.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
COUNT = "from lowhunt.registry import discover;print(len(discover()))"
PLUGIN_IDS = ("import json;from lowhunt.registry import discover;"
              "print(json.dumps([m.id for m in discover() if m.id.startswith(PREFIX)]))"
              .replace("PREFIX", repr("LH-PLG")))


def run_python(code: str, env_extra=None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "LOWHUNT_PLUGINS": ""})
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, "-c", code], cwd=str(ROOT), env=env,
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
    )


def test_a_plugin_file_registers_its_check():
    proc = run_python(PLUGIN_IDS, {"LOWHUNT_PLUGINS": "examples/plugin_demo.py"})
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.strip()) == ["LH-PLG-001"]


def baseline() -> int:
    """The registry size with no plugin loaded - never a hard-coded number."""
    return int(run_python(COUNT).stdout.strip())


def test_the_same_load_without_the_variable_changes_nothing():
    proc = run_python(COUNT)
    assert int(proc.stdout.strip()) == baseline()
    ids = run_python(PLUGIN_IDS)
    assert json.loads(ids.stdout.strip()) == []


def test_a_broken_plugin_is_reported_and_survived(tmp_path):
    bad = tmp_path / "bad_plugin.py"
    source = "raise RuntimeError(" + chr(39) + "boom" + chr(39) + ")" + chr(10)
    bad.write_text(source, encoding="utf-8")
    proc = run_python(COUNT, {"LOWHUNT_PLUGINS": str(bad)})
    assert proc.returncode == 0
    assert int(proc.stdout.strip()) == baseline()
    assert "failed to load plugin" in (proc.stderr or "")
