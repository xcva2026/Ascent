"""PyCharm-friendly entry point - one file, no arguments needed.

Why this file exists
--------------------
1. Right-click -> Run works. PyCharm runs the file it can see; the package has
   no top-level script, so without this every checkout would need a hand-made run
   configuration for "python -m lowhunt".
2. The 'demo' subcommand proves a fresh checkout in one process: it starts the
   flawed fixture in a background thread, scans it, and writes the reports - no
   second terminal needed. With no arguments at all, it does exactly that.
3. 'test' and 'lint' run through this file too, so a PyCharm run configuration
   never depends on the IDE's pytest integration, on the test-runner setting, or
   on how the project folder happens to be named.

    python run.py                      # demo (fixture + scan + reports)
    python run.py demo --lang zh
    python run.py scan -u https://example.com -o reports/site
    python run.py test                 # the same suite CI runs
    python run.py lint                 # zero-dependency static checks

Exit codes are forwarded: 0 clean, 1 findings at the fail threshold, 2 usage or
runtime error, 130 interrupted.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def _prepare() -> None:
    """Make the checkout importable and put reports/ where the user expects.

    PyCharm's working directory can be anything (project root, the script folder,
    or a custom one) and the tests import 'conftest' directly. Pinning both here
    removes a whole class of "works in my terminal" failures.
    """
    os.chdir(ROOT)
    for extra in (ROOT, ROOT / "tests", ROOT / "examples", ROOT / "tools"):
        path = str(extra)
        if path not in sys.path:
            sys.path.insert(0, path)


def run_demo(argv: list[str]) -> int:
    """Start the fixture in-process, then scan it."""
    _prepare()
    from http.server import ThreadingHTTPServer

    from vulnerable_site import Handler  # type: ignore[import-not-found]

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"fixture listening on http://127.0.0.1:{port}", file=sys.stderr)
    from lowhunt.cli import main as cli_main

    try:
        return cli_main([
            "scan",
            "-u", f"http://127.0.0.1:{port}",
            "-o", str(ROOT / "reports" / "demo"),
            "--profile", "quick",
            "--no-progress",
            *argv,
        ])
    finally:
        server.shutdown()
        server.server_close()


def run_tests(argv: list[str]) -> int:
    _prepare()
    import pytest

    args = list(argv) or ["-q", "-p", "no:cacheprovider"]
    return int(pytest.main([str(ROOT / "tests"), *args]))


def run_lint(argv: list[str]) -> int:
    """Run tools/lint.py.

    It lives outside the package, so it is loaded by path instead of by name:
    a bare 'import lint' relies on sys.path surgery and leaves the IDE unable to
    resolve the symbol (PyCharm flags it as an undefined reference).
    """
    _prepare()
    import importlib.util

    path = ROOT / "tools" / "lint.py"
    spec = importlib.util.spec_from_file_location("lowhunt_tools_lint", path)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves annotations through sys.modules[cls.__module__], so a
    # module loaded by path must be registered before it is executed.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return int(module.main(list(argv)))


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    _prepare()
    if not args:
        print("no arguments given: running the demo (fixture + scan)", file=sys.stderr)
        return run_demo([])
    head, rest = args[0], args[1:]
    if head == "demo":
        return run_demo(rest)
    if head == "test":
        return run_tests(rest)
    if head == "lint":
        return run_lint(rest)
    try:
        from lowhunt.cli import main as cli_main
    except ModuleNotFoundError as exc:
        # A fresh checkout without `pip install .` used to end in a raw
        # ModuleNotFoundError traceback; say what to install instead.
        if exc.name in {"httpx", "rich", "yaml"}:
            print(
                "missing dependency %r: run 'pip install .' "
                "(or 'pip install httpx rich PyYAML')" % exc.name,
                file=sys.stderr,
            )
            return 2
        raise

    return cli_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
