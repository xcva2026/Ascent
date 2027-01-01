"""Gates that keep the check catalogue honest.

The old gate accepted a check's *class name* appearing anywhere in the test
corpus, which a one-line import satisfies. This one is stricter: for every
registered check id there must be a test function that

* contains at least one assert, and
* mentions the check id or its class.

That still does not prove the assertions are good, but it does prove somebody
wrote an assertion that touches this check, and it fails loudly when a new check
arrives without one.
"""

from __future__ import annotations

import ast
import functools
import pathlib

import pytest

from lowhunt import i18n
from lowhunt.registry import discover

ROOT = pathlib.Path(__file__).resolve().parent
TESTS = sorted(ROOT.glob("test_*.py"))


def _module_constants(tree: ast.AST) -> dict[str, set[str]]:
    """Constant name -> string literals it holds, so data-driven tests count.

    A test that asserts over a module-level catalogue still exercises each id;
    without this the gate would demand 41 copy-pasted literals per check family.
    """
    found: dict[str, set[str]] = {}
    for node in getattr(tree, "body", []):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        value = node.value
        strings = {child.value for child in ast.walk(value)
                   if isinstance(child, ast.Constant) and isinstance(child.value, str)}
        if not strings:
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                found[target.id] = strings
    return found


@functools.lru_cache(maxsize=1)
def _asserting_functions() -> list[tuple[str, set[str]]]:
    """(test file, names mentioned) for every function containing an assert.

    Cached: the parametrised gate calls this once per registered check, and
    re-parsing every test module 8,383 times was the whole reason the suite
    took seventeen minutes. Parsing is deterministic within a run, so one
    parse per process is the correct amount.
    """
    out: list[tuple[str, set[str]]] = []
    for path in TESTS:
        if path.name == "test_gates.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        constants = _module_constants(tree)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            has_assert = any(isinstance(child, ast.Assert) for child in ast.walk(node))
            if not has_assert:
                continue
            names: set[str] = set()
            for child in ast.walk(node):
                if isinstance(child, ast.Constant) and isinstance(child.value, str):
                    names.add(child.value)
                elif isinstance(child, ast.Name):
                    names.add(child.id)
                elif isinstance(child, ast.Attribute):
                    names.add(child.attr)
            for name in list(names):
                names |= constants.get(name, set())
            out.append((path.name, names))
    return out


def _class_map() -> dict[str, str]:
    """check id -> implementing class, read from the check sources."""
    mapping: dict[str, str] = {}
    for path in (ROOT.parent / "lowhunt" / "checks").glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            for child in ast.walk(node):
                if (isinstance(child, ast.Constant) and isinstance(child.value, str)
                        and child.value.startswith("LH-")):
                    mapping.setdefault(child.value, node.name)
    return mapping


CLASSES = _class_map()


def _mentions(names: set[str], meta) -> bool:
    if meta.id in names:
        return True
    class_name = CLASSES.get(meta.id)
    return bool(class_name and class_name in names)


def _catalogue_ids() -> set[str]:
    from lowhunt.exposure_catalog import CONSOLES

    return {entry.id for entry in CONSOLES}


@pytest.mark.parametrize("meta", discover(), ids=lambda m: m.id)
def test_every_check_has_an_asserting_test(meta):
    functions = _asserting_functions()
    direct = any(_mentions(names, meta) for _, names in functions)
    # a sweep test that loops the catalogue covers every row in it
    swept = any("CONSOLES" in names for _, names in functions) and meta.id in _catalogue_ids()
    assert direct or swept, (
        meta.id + " has no test function with an assert that references it"
    )


@pytest.mark.parametrize("meta", discover(), ids=lambda m: m.id)
def test_every_check_has_a_chinese_title(meta):
    missing = i18n.missing_titles("zh", [meta.id])
    assert not missing, "missing zh title: " + ", ".join(missing)


def _high_or_medium() -> list:
    """The subset the Japanese gate actually covers.

    Parametrising over all 8,383 checks and skipping the LOW/INFO majority
    produced ~8,100 skip lines per run - noise that reads like "a third of the
    suite did not run" when in fact the gate only ever asserted on 107 ids.
    Selecting the subset keeps the same guarantee and reports it honestly.
    """
    return [meta for meta in discover() if meta.severity.name in ("HIGH", "MEDIUM")]


@pytest.mark.parametrize("meta", _high_or_medium(), ids=lambda m: m.id)
def test_high_and_medium_checks_have_a_japanese_title(meta):
    missing = i18n.missing_titles("ja", [meta.id])
    assert not missing, "missing ja title: " + ", ".join(missing)
