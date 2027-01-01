"""Zero-dependency static checks: unused imports, long lines, bare excepts.

Stands in for ``ruff``/``flake8`` where installing them is not an option. The
scope is deliberately narrow - only checks that are cheap to get *right*. A
linter that cries wolf gets ignored, so anything requiring data-flow analysis is
left to a type checker.

Suppression follows the same convention as the real tools::

    except Exception:  # noqa: S110
    except Exception:  # noqa        (suppresses every code on that line)

    python tools/lint.py            # human output, exit 1 on findings
    python tools/lint.py --json     # machine output
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path

MAX_LINE = 108

_NOQA = re.compile(r"#\s*noqa(?::\s*([A-Z0-9, ]+))?", re.I)
_WORD = re.compile(r"[A-Za-z_]\w*")


class Issue:
    """One finding. Deliberately not a dataclass.

    This module is sometimes loaded by path (spec_from_file_location without a
    sys.modules entry), and a dataclass dies there: dataclasses resolves
    cls.__module__ and finds None. Nothing here needs dataclass machinery, so
    not using it is the fix.
    """

    __slots__ = ("path", "line", "column", "kind", "message")

    def __init__(self, path: str, line: int, column: int, kind: str, message: str) -> None:
        self.path = path
        self.line = line
        self.column = column
        self.kind = kind
        self.message = message

    def as_dict(self) -> dict[str, object]:
        return {
            "path": self.path, "line": self.line, "column": self.column,
            "kind": self.kind, "message": self.message,
        }

    def render(self) -> str:
        return f"{self.path}:{self.line}:{self.column}: {self.kind} {self.message}"


# --------------------------------------------------------------------------- #
# noqa handling
# --------------------------------------------------------------------------- #

NoqaMap = dict[int, set[str] | str]


def collect_noqa(source: str) -> NoqaMap:
    found: NoqaMap = {}
    for number, line in enumerate(source.splitlines(), 1):
        match = _NOQA.search(line)
        if not match:
            continue
        codes = match.group(1)
        found[number] = {c.strip() for c in codes.split(",") if c.strip()} if codes else "ALL"
    return found


def suppressed(noqa: NoqaMap, line: int, code: str) -> bool:
    entry = noqa.get(line)
    if entry is None:
        return False
    if entry == "ALL":
        return True
    return code in entry


# --------------------------------------------------------------------------- #
# name collection
# --------------------------------------------------------------------------- #


class _UsageVisitor(ast.NodeVisitor):
    """Collects every name the module body actually reads.

    ``visit_Import`` deliberately does not recurse: an import statement's own
    aliases must not count as uses of themselves, which is the bug that makes a
    naive ``ast.walk`` implementation report zero unused imports forever.
    """

    def __init__(self) -> None:
        self.used: set[str] = set()

    def visit_Import(self, node: ast.Import) -> None:      # noqa: N802
        return

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:  # noqa: N802
        return

    def visit_Name(self, node: ast.Name) -> None:          # noqa: N802
        self.used.add(node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:  # noqa: N802
        root: ast.expr = node
        while isinstance(root, ast.Attribute):
            root = root.value
        if isinstance(root, ast.Name):
            self.used.add(root.id)
        self.generic_visit(node)

    # NOTE: no visit_Constant. Counting every word inside every string literal
    # made a module that merely *mentions* "html" in its docstring look like it
    # used 'import html', which is how nine dead imports survived this checker
    # (PyCharm's inspection caught them). Forward references live in annotations,
    # and those are collected explicitly by _annotation_names().


def _imported_names(tree: ast.AST) -> dict[str, int]:
    found: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                found.setdefault(name, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                found.setdefault(alias.asname or alias.name, node.lineno)
    return found


def _annotation_names(tree: ast.AST) -> set[str]:
    """Names referenced from annotations, including string forward references.

    'from __future__ import annotations' turns every annotation into a string, so
    the type names a module imports for typing appear nowhere else. Unparsing the
    annotation node and scanning it keeps those imports counted without treating
    prose in a docstring as code.
    """
    found: set[str] = set()
    for node in ast.walk(tree):
        annotation: ast.expr | None = None
        if isinstance(node, ast.arg):
            annotation = node.annotation
        elif isinstance(node, ast.AnnAssign):
            annotation = node.annotation
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            annotation = node.returns
        if annotation is None:
            continue
        try:
            found.update(_WORD.findall(ast.unparse(annotation)))
        except Exception:  # noqa: S110 - unparseable annotation is not a lint error
            continue
    return found


def _has_all(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if (isinstance(node, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)):
            return True
    return False


def check_unused_imports(path: Path, tree: ast.AST, noqa: NoqaMap) -> list[Issue]:
    if _has_all(tree):
        return []                      # a module with __all__ is re-exporting on purpose
    imported = _imported_names(tree)
    if not imported:
        return []
    visitor = _UsageVisitor()
    visitor.visit(tree)
    used = visitor.used | _annotation_names(tree)
    return [
        Issue(str(path), line, 0, "F401", f"imported but unused: {name}")
        for name, line in sorted(imported.items(), key=lambda kv: kv[1])
        if name not in used and not suppressed(noqa, line, "F401")
    ]


# --------------------------------------------------------------------------- #
# line length / except handling
# --------------------------------------------------------------------------- #


def check_lines(path: Path, source: str, noqa: NoqaMap) -> list[Issue]:
    issues: list[Issue] = []
    for number, line in enumerate(source.splitlines(), 1):
        if len(line) > MAX_LINE and not suppressed(noqa, number, "E501"):
            issues.append(Issue(
                str(path), number, MAX_LINE, "E501",
                f"line too long ({len(line)} > {MAX_LINE})",
            ))
    return issues


def check_except_handling(path: Path, tree: ast.AST, noqa: NoqaMap) -> list[Issue]:
    issues: list[Issue] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if node.type is None and not suppressed(noqa, node.lineno, "E722"):
            issues.append(Issue(
                str(path), node.lineno, node.col_offset, "E722",
                "bare 'except:' also swallows SystemExit and KeyboardInterrupt",
            ))
        elif (isinstance(node.type, ast.Name) and node.type.id == "Exception"
              and len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
              and not suppressed(noqa, node.lineno, "S110")):
            issues.append(Issue(
                str(path), node.lineno, node.col_offset, "S110",
                "'except Exception: pass' hides the failure entirely",
            ))
    return issues


# --------------------------------------------------------------------------- #
# driver
# --------------------------------------------------------------------------- #


def check_file(path: Path) -> list[Issue]:
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [Issue(str(path), 0, 0, "E000", f"unreadable: {exc}")]
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        return [Issue(str(path), exc.lineno or 0, exc.offset or 0, "E999", str(exc))]

    noqa = collect_noqa(source)
    issues: list[Issue] = []
    issues.extend(check_unused_imports(path, tree, noqa))
    issues.extend(check_except_handling(path, tree, noqa))
    issues.extend(check_lines(path, source, noqa))
    return issues


def iter_sources(root: Path) -> list[Path]:
    out: list[Path] = []
    for candidate in root.glob("**/*.py"):
        if set(candidate.parts) & {"__pycache__", ".git", ".pytest_cache", "build", "dist"}:
            continue
        out.append(candidate)
    return sorted(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", default=None,
                        help="files or directories (default: lowhunt tests examples tools)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    roots = [Path(p) for p in (args.paths or ["lowhunt", "tests", "examples", "tools"])]
    files: list[Path] = []
    for root in roots:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            files.extend(iter_sources(root))

    issues: list[Issue] = []
    for path in files:
        issues.extend(check_file(path))

    if args.json:
        print(json.dumps([i.as_dict() for i in issues], indent=2))
    else:
        for issue in issues:
            print(issue.render())
        kinds: dict[str, int] = {}
        for issue in issues:
            kinds[issue.kind] = kinds.get(issue.kind, 0) + 1
        summary = ", ".join(f"{k}={v}" for k, v in sorted(kinds.items())) or "clean"
        print(f"\n{len(files)} file(s) checked · {len(issues)} issue(s) · {summary}")

    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
