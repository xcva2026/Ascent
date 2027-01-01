"""``python -m lowhunt`` entry point."""

from __future__ import annotations

import sys

_INSTALL_HINT = "missing dependency %r: run 'pip install .' (or 'pip install httpx rich PyYAML')"


def _run() -> int:
    import lowhunt

    if sys.argv[1:] in (["--version"], ["-V"]):
        print("lowhunt " + lowhunt.__version__)
        return 0
    try:
        from lowhunt.cli import main
    except ModuleNotFoundError as exc:
        if exc.name in {"httpx", "rich", "yaml"}:
            print(_INSTALL_HINT % exc.name, file=sys.stderr)
            return 2
        raise
    return main()


if __name__ == "__main__":
    sys.exit(_run())
