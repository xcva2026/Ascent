"""Write a reproducible file manifest: path, line count, content hash.

The hash is taken over LF-normalised bytes, so a checkout with CRLF endings and
one with LF endings produce the same line - which is what makes the manifest
useful for answering "has this tree been modified?" across two copies.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SKIP_DIRS = {
    "__pycache__", ".pytest_cache", ".git", "reports", "build", "dist", "pack", ".cache",
}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def files(root: pathlib.Path = ROOT):
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        if path.suffix in SKIP_SUFFIXES:
            continue
        yield rel, path


def main() -> int:
    # Usage: manifest.py [TREE] [OUTFILE]
    #   TREE    directory to describe (default: this checkout)
    #   OUTFILE a file path; a directory argument is accepted and means
    #           "<that directory>-manifest.txt" next to it, which is what
    #           "describe a packaged copy" looks like from the shell.
    target_root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT
    if not target_root.is_dir():
        print(f"not a directory: {target_root}", file=sys.stderr)
        return 2
    target = (pathlib.Path(sys.argv[2]) if len(sys.argv) > 2
              else target_root.with_name(target_root.name + "-manifest.txt"))

    rows = []
    for rel, path in files(target_root):
        raw = path.read_bytes()
        text = raw.replace(b"\r\n", b"\n")
        digest = hashlib.sha256(text).hexdigest()[:16]
        try:
            lines = text.count(b"\n") + (0 if text.endswith(b"\n") else 1)
        except Exception:  # noqa: S110 - binary files only need a hash
            lines = 0
        rows.append((rel.as_posix(), lines, digest))

    lines_out = [
        "# lowhunt manifest: path | lines | sha256[:16] over LF-normalised bytes",
        f"# {len(rows)} files",
    ]
    lines_out += [f"{name} | {count} | {digest}" for name, count, digest in rows]
    target.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
    print(f"{len(rows)} files -> {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
