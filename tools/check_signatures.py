"""Public signatures must not say Any - roadmap item B1.

Any is honest in exactly two places: passthrough parameters (args/kwargs) and
genuinely polymorphic slots whose contract is described in prose instead
(BaseCheck.run takes a Target or an Observation). Every other Any is a seam no
type checker can see through, and this project has no type checker - so this
script is the checker.

    python tools/check_signatures.py            # fail on an unmarked Any
    python tools/check_signatures.py --list     # print every one, exit 0

An intentional Any is marked on the def line with:   # noqa: ANYSIG
"""

from __future__ import annotations

import argparse
import ast
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "lowhunt"
NOQA = re.compile(r"#\s*noqa:\s*ANYSIG\b")


def _says_any(annotation) -> bool:
    """True only for a *bare* Any.

    Any nested inside a generic is information, not absence of it: dict[str, Any]
    still tells the caller "a JSON object", Callable[[], Any] still says the
    argument is a thunk. A bare Any says nothing at all, and that is the seam this
    check exists to find.
    """
    if annotation is None:
        return False
    if isinstance(annotation, ast.Name):
        return annotation.id == "Any"
    if isinstance(annotation, ast.Attribute):
        return annotation.attr == "Any"
    return False


def _slots(node):
    args = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
    for arg in args:
        if arg.arg in ("self", "cls"):
            continue
        yield arg.arg, arg.annotation
    yield "return", node.returns


def violations(root: pathlib.Path = PACKAGE):
    found = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        suppressed = {
            number
            for number, text in enumerate(source.splitlines(), 1)
            if NOQA.search(text)
        }
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name.startswith("_"):
                continue
            first = min(
                [node.lineno] + [d.lineno for d in node.decorator_list]
            )
            if first in suppressed:
                continue
            for name, annotation in _slots(node):
                if _says_any(annotation):
                    found.append((str(path.relative_to(ROOT)), first, node.name, name))
    return found


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="public signatures must not say Any")
    parser.add_argument("--list", action="store_true",
                        help="print every unmarked Any and exit 0")
    args = parser.parse_args(argv)

    found = violations()
    for path, line, func, name in found:
        print("%s:%d: %s() has Any in %s" % (path, line, func, name))
    if args.list:
        return 0
    if found:
        print("%d public signature(s) say Any; annotate them or add # noqa: ANYSIG"
              % len(found), file=sys.stderr)
        return 2
    print("public signatures: 0 Any")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
