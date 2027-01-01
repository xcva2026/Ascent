"""Standards conformance that a public template set made worth checking.

* RFC 9116 says a security.txt needs Contact and Expires, and that an expired
  file should be treated as absent - so an expired file is a finding, not a pass.
* The sensitive-file probe table is data, but it has invariants: every probe
  must declare a content marker (a 200 alone proves nothing) and the paths must
  stay unique.
"""

from __future__ import annotations

import pytest
from conftest import FakeTransport, make_snapshot, run
from lowhunt.checks.base import CheckContext
from lowhunt.checks.files import PROBES
from lowhunt.checks.info import SecurityTxtCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope


def _ctx(body: str, status: int = 200, content_type: str = "text/plain") -> CheckContext:
    def handler(url: str, kw):
        return make_snapshot(
            url=url, status=status,
            headers={"content-type": content_type},
            body=body.encode("utf-8"),
        )

    target = Target.parse("https://example.com")
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        FakeTransport(handler),  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )


def _check(ctx: CheckContext):
    return run(SecurityTxtCheck().run(ctx, ctx.target))


# --------------------------------------------------------------------------- #
# RFC 9116
# --------------------------------------------------------------------------- #
def test_complete_security_txt_is_silent():
    body = "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n"
    assert _check(_ctx(body)) == []


def test_expired_security_txt_is_reported():
    body = "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    out = _check(_ctx(body))
    assert out
    assert "Expires is in the past" in out[0].summary


def test_missing_expires_is_reported():
    body = "Contact: mailto:security@example.com\n"
    out = _check(_ctx(body))
    assert out
    assert "no Expires field" in out[0].summary


def test_unparsable_expires_is_reported():
    body = "Contact: mailto:security@example.com\nExpires: soon\n"
    out = _check(_ctx(body))
    assert out
    assert "unparsable Expires" in out[0].summary


def test_missing_file_is_still_a_finding():
    out = _check(_ctx("<!doctype html><html>not found</html>", status=404, content_type="text/html"))
    assert out
    assert out[0].severity.name == "INFO"


# --------------------------------------------------------------------------- #
# probe-table invariants
# --------------------------------------------------------------------------- #
def test_every_probe_declares_a_content_marker():
    """A 200 means nothing on its own; every probe must name bytes it expects."""
    empty = [probe.path for probe in PROBES if not probe.markers]
    assert not empty, "probes without markers: " + ", ".join(empty)


def test_probe_paths_are_unique():
    paths = [probe.path for probe in PROBES]
    assert len(paths) == len(set(paths))


def test_probe_table_covers_the_expected_families():
    paths = {probe.path for probe in PROBES}
    for required in (
        "/.env", "/.aws/credentials", "/sftp-config.json",
        "/config/database.yml", "/application.properties", "/backup.zip",
    ):
        assert required in paths, required


def test_git_family_has_exactly_one_owner():
    """Git needs HEAD+config to escalate, so LH-GIT-001 owns it outright.
    A second probe here would report the same URL at a second severity."""
    from lowhunt.registry import discover

    ids = {meta.id for meta in discover()}
    assert "LH-GIT-001" in ids
    assert not [probe.path for probe in PROBES if "/.git/" in probe.path]


@pytest.mark.parametrize("path", [probe.path for probe in PROBES])
def test_probe_paths_are_absolute_and_clean(path):
    assert path.startswith("/")
    assert ".." not in path
    assert not path.endswith("//")

# --------------------------------------------------------------------------- #
# the linter itself
# --------------------------------------------------------------------------- #
def _load_linter():
    import importlib.util
    import pathlib
    import sys

    path = pathlib.Path(__file__).resolve().parent.parent / "tools" / "lint.py"
    spec = importlib.util.spec_from_file_location("lowhunt_tools_lint_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module      # dataclasses needs this to resolve types
    spec.loader.exec_module(module)
    return module


def test_linter_flags_an_import_mentioned_only_in_a_docstring(tmp_path):
    """The blind spot PyCharm's inspection exposed.

    This checker used to count every word inside every string literal as a use,
    so 'import json' in a module whose docstring says "json" passed silently.
    """
    linter = _load_linter()
    path = tmp_path / "mod.py"
    path.write_text(
        '"""A module that talks about json in prose."""\n\nimport json\n\nVALUE = 1\n',
        encoding="utf-8",
    )
    kinds = [issue.kind for issue in linter.check_file(path)]
    assert "F401" in kinds


def test_linter_keeps_imports_used_only_in_annotations(tmp_path):
    linter = _load_linter()
    path = tmp_path / "types_only.py"
    path.write_text(
        "from __future__ import annotations\n"
        "from typing import TYPE_CHECKING\n\n"
        "if TYPE_CHECKING:\n"
        "    from decimal import Decimal\n\n\n"
        "def convert(value: \"Decimal\") -> None:\n"
        "    return None\n",
        encoding="utf-8",
    )
    issues = [issue for issue in linter.check_file(path) if issue.kind == "F401"]
    assert not issues, [issue.render() for issue in issues]
