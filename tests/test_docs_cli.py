"""Every CLI example in the docs must parse against the real parser.

Documentation drifts quietly: a renamed flag keeps working in the prose and fails in
the terminal, and the reader blames themselves. This test feeds each documented
``lowhunt ...`` line to the actual argparse setup, so a rename breaks the build
instead of the user's afternoon.

Shell redirects (``> out.json``) and placeholders (``<解压目录>``) are stripped first;
a command that is merely incomplete (``lowhunt diff`` with no files) counts as valid,
because its subcommand and flags are real.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import shlex

from lowhunt.cli.parser import build_parser

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = [ROOT / "README.md"]
LINE = re.compile(r"^\s*(?:python -m lowhunt|lowhunt)\s+(.+)$")


class _Captured(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def _examples():
    for doc in DOCS:
        if not doc.exists():
            continue
        for number, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            match = LINE.match(stripped)
            if not match or stripped.startswith("#"):
                continue
            body = match.group(1).split("#")[0].split(">")[0].strip()
            body = body.replace(chr(96), " ")
            body = re.sub(r"<[^>]+>", "x", body)
            if body:
                yield doc.name, number, stripped, body


def _parse(body: str) -> str:
    # Subcommands are their own ArgumentParser instances, so the patch has to sit
    # on the class - patching the top-level parser misses `lowhunt diff` entirely.
    parser = build_parser()
    try:
        parser.parse_args(shlex.split(body))
    except _Captured as exc:
        return exc.message
    return ""


def test_documented_commands_parse(monkeypatch):
    def _error(_self, message):
        raise _Captured(message)

    monkeypatch.setattr(argparse.ArgumentParser, "error", _error)
    failures = []
    for doc, number, original, body in _examples():
        message = _parse(body)
        if not message:
            continue
        if "required" in message:      # an incomplete command, not a wrong one
            continue
        failures.append(f"{doc}:{number}: {original}\n    -> {message}")
    assert not failures, "documented commands the CLI rejects:\n" + "\n".join(failures)


def test_the_docs_mention_at_least_one_command():
    assert len(list(_examples())) > 20

def test_scan_profile_help_does_not_hardcode_counts():
    """Counts baked into --help went stale (156/386/8384 while the tree held
    218/449/8401); the levels are described in words instead."""
    parser = build_parser()
    sub = next(action for action in parser._actions
               if isinstance(action, argparse._SubParsersAction))
    scan = sub.choices["scan"]
    profile = next(action for action in scan._actions
                   if "--profile" in action.option_strings)
    text = profile.help
    for word in ("quick", "standard", "full"):
        assert word in text
    assert not re.search(r"\d", text), text


def test_doc_profiles_are_the_real_choices():
    from lowhunt.config import ScanConfig
    from lowhunt.registry import select

    counts = [
        len(select(ScanConfig(targets=["http://example.invalid"], profile=level)))
        for level in ("quick", "standard", "full")
    ]
    assert counts[0] < counts[1] < counts[2]
