"""Build a clean, releasable copy of this checkout.

The delivery tree is the first thing a reader opens, so it must not contain scan
artefacts, byte-code caches or stray files - and building it should not be a
manual "copy everything except..." ritual that drifts every time.

    python tools/package.py --dest D:/lowhunt-release --zip
    python tools/package.py --dest D:/lowhunt-release --zip --bundle

What gets excluded, and why:

* reports/      - scan output. Shipping it hands the reader someone else's
                  findings and quietly inflates the tree.
* __pycache__/, *.pyc, .pytest_cache/, build/, dist/, *.egg-info/
                - regenerable, and they make an offline machine's file watcher
                  slow or (with antivirus) block the first test run.
* .idea/workspace.xml
                - per-user IDE state. The run configs themselves are part of the
                  product: they are what makes "open the folder, press Run" work.

The optional --bundle writes the same flat text dump used for code review: one
index, then every file with a header. It is generated from the packaged tree, so
the two artefacts can never disagree.
"""

from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    "__pycache__", ".pytest_cache", ".git", ".mypy_cache", ".ruff_cache",
    "reports", "build", "dist", "pack", ".cache",
    # Build outputs that have landed in the tree before and inflated the package
    # from 821 KiB to 12.7 MiB (cargo target/). Anything a toolchain writes goes
    # here rather than into a /XD flag somebody has to remember.
    "target", "node_modules", ".venv", "venv", ".tox",
}
SKIP_SUFFIXES = {".pyc", ".pyo"}
SKIP_FILES = {"workspace.xml"}


def _looks_like_report_dir(path: Path) -> bool:
    """True when a directory is a previous scan output, whatever it is called.

    The default output directory is reports/, but -o lets anyone put findings in
    an arbitrary folder. Shipping those would hand the reader somebody else's
    results, so they are detected by content rather than by name.
    """
    if not path.is_dir():
        return False
    for child in path.iterdir():
        if not child.is_file():
            continue
        if child.suffix in {".sarif", ".json"} and child.name.startswith("lowhunt-"):
            return True
    return False


def _ignore(directory: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        path = Path(directory) / name
        if name in SKIP_DIRS or name.endswith(".egg-info"):
            ignored.add(name)
        elif path.is_dir() and _looks_like_report_dir(path):
            ignored.add(name)
        elif path.suffix in SKIP_SUFFIXES:
            ignored.add(name)
        elif name in SKIP_FILES:
            ignored.add(name)
    return ignored


def copy_tree(dest: Path) -> list[Path]:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(ROOT, dest, ignore=_ignore)
    return sorted(p for p in dest.rglob("*") if p.is_file())


def write_zip(dest: Path, files: list[Path], zip_path: Path) -> Path:
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, Path(dest.name) / path.relative_to(dest))
    return zip_path


def write_bundle(dest: Path, files: list[Path], bundle_path: Path) -> Path:
    rel = [p.relative_to(dest).as_posix() for p in files]
    lines = [
        "==== LOWHUNT SOURCE BUNDLE ====",
        f"files: {len(rel)}",
        f"source: {dest.as_posix()} (excluding reports, caches, binaries)",
        "",
        "---- FILE INDEX ----",
    ]
    width = len(str(len(rel)))
    lines.extend(f"{index:>{width}}. {name}" for index, name in enumerate(rel, 1))
    lines.append("")
    for index, (name, path) in enumerate(zip(rel, files), 1):
        raw = path.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        text = text.replace("\r\n", "\n")
        lines.append("")
        lines.append("=" * 78)
        lines.append(f"### FILE {index}/{len(rel)}: {name}   "
                     f"({text.count(chr(10))} lines, {len(raw)} bytes)")
        lines.append("=" * 78)
        lines.append(text.rstrip("\n"))
    bundle_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return bundle_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="package lowhunt for delivery")
    parser.add_argument("--dest", default=None,
                        help="destination directory (default: <parent>/lowhunt-release)")
    parser.add_argument("--zip", action="store_true", help="also write a .zip next to it")
    parser.add_argument("--bundle", action="store_true",
                        help="also write a flat text bundle of every source file")
    args = parser.parse_args(argv)

    dest = Path(args.dest) if args.dest else ROOT.parent / "lowhunt-release"
    files = copy_tree(dest)
    print(f"copied {len(files)} file(s) -> {dest}")
    if args.zip:
        # dest.name + ".zip", not dest.with_suffix(".zip"): Path treats the last
        # dot as a suffix, so a version-stamped name like lowhunt-1.0.0b2-200
        # produced lowhunt-1.0.zip and the release silently dropped its version.
        zip_path = dest.parent / (dest.name + ".zip")
        write_zip(dest, files, zip_path)
        print(f"zip      {zip_path} ({zip_path.stat().st_size // 1024} KiB)")
    if args.bundle:
        bundle_path = dest.parent / "pack" / f"{dest.name}.bundle.txt"
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        write_bundle(dest, files, bundle_path)
        print(f"bundle   {bundle_path} ({bundle_path.stat().st_size // 1024} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
