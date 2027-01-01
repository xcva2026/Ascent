"""The labelled lab, one module per WSTG family.

tools/recall_lab.py is the working benchmark: one process, 45 planted defects, one
command. It is also one 334-line script where every defect is a branch inside a
hand-written HTTP handler, which is why growing it to 110+ needs a shape first.

This package is that shape. It holds data (what defect exists, on which path, which
check should catch it) separately from serving (a handler that behaves that way).
Nothing here runs yet: the modules declare the plan, defects.py validates it, and
tests/test_lab_skeleton.py keeps the declarations honest.

Roadmap: lab/README.md (how to add one), docs/wstg/COVERAGE.md (the matrix).
Depends on: nothing - it must stay importable on a bare interpreter.
Blocks: the 45 -> 110 expansion, and any per-family recall number.
"""

from __future__ import annotations

__all__ = ["defects", "fixtures"]
