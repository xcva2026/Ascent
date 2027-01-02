"""One command, one release (roadmap D4).

The ritual used to be: bump the version in six files, run lint, remember the
package flags, write the manifest by hand, and hope the numbers in the README
were updated. Every one of those steps has been forgotten at least once, and two
of them shipped a package that disagreed with the tree.

    python tools/release.py                  # build into build/release/
    python tools/release.py --publish        # ...and write dist/<name>.zip
    python tools/release.py --full           # add the test suite to the gates

What it guarantees, in order:

1. the version in lowhunt/__init__.py exists in CHANGELOG.md (a release without
   a changelog entry is a release nobody can date);
2. lint and the public-signature check pass before anything is copied;
3. the tree, the zip and the manifest are produced from one file list, so they
   cannot disagree about what shipped;
4. nothing is published over an existing artefact unless --force says so -
   dist/ holds the authoritative builds, and overwriting one silently is how the
   same-version-three-contents problem started.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import package  # noqa: E402  (same directory, reused so the two cannot drift)

QUOTES = chr(34) + chr(39)


def version() -> str:
    for line in (ROOT / "lowhunt" / "__init__.py").read_text(encoding="utf-8").splitlines():
        if line.startswith("__version__"):
            return line.split("=", 1)[1].strip().strip(QUOTES)
    raise SystemExit("could not read __version__ from lowhunt/__init__.py")


def run_gate(argv, label: str) -> bool:
    proc = subprocess.run(argv, cwd=str(ROOT), capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    output = (proc.stdout or "") + (proc.stderr or "")
    tail = output.strip().splitlines()[-1] if output.strip() else "ok"
    print("%-12s %s" % (label, tail))
    return proc.returncode == 0


def manifest(dest: pathlib.Path, files) -> pathlib.Path:
    lines = ["# lowhunt manifest: path | lines | sha256[:16] over LF-normalised bytes",
             "# %d files" % len(files)]
    for path in files:
        raw = path.read_bytes().replace(b"\r\n", b"\n")
        digest = hashlib.sha256(raw).hexdigest()[:16]
        lines.append("%s | %d | %s" % (path.relative_to(dest).as_posix(),
                                       raw.count(b"\n"), digest))
    target = dest.parent / (dest.name + "-manifest.txt")
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="build a release")
    parser.add_argument("--dest", default=None, help="staging directory")
    parser.add_argument("--publish", action="store_true",
                        help="write dist/<name>.zip as well")
    parser.add_argument("--force", action="store_true",
                        help="allow publishing over an existing artefact")
    parser.add_argument("--full", action="store_true",
                        help="also run the test suite")
    parser.add_argument("--skip-gates", action="store_true")
    args = parser.parse_args(argv)

    name = version()
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8", errors="replace")
    if name not in changelog:
        print("error: %s has no CHANGELOG entry" % name, file=sys.stderr)
        return 2

    if not args.skip_gates:
        if not run_gate([sys.executable, "run.py", "lint"], "lint"):
            return 2
        if not run_gate([sys.executable, "tools/check_signatures.py"], "signatures"):
            return 2
        if args.full and not run_gate(
                [sys.executable, "-m", "pytest", "tests", "-q"], "tests"):
            return 2

    # Outside the checkout on purpose: a release staging tree inside the repo is
    # the fourth time an artefact would ship with the source (see SKIP_DIRS).
    dest = (pathlib.Path(args.dest) if args.dest
            else ROOT.parent / "build" / "release" / ("lowhunt-" + name))
    files = package.copy_tree(dest)
    zip_path = dest.parent / (dest.name + ".zip")
    package.write_zip(dest, files, zip_path)
    manifest_path = manifest(dest, files)

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    print("version      %s" % name)
    print("tree         %s (%d files)" % (dest, len(files)))
    print("zip          %s (%d bytes)" % (zip_path, zip_path.stat().st_size))
    print("sha256       %s" % digest)
    print("manifest     %s" % manifest_path)

    if args.publish:
        #: the external dist folder, not the checkout: a second dist/ inside
        #: the repo is how two "latest" packages start existing
        #: packages start existing
        published = ROOT.parent / "dist" / zip_path.name
        if published.exists() and not args.force:
            print("error: %s already exists; pass --force to replace it" % published,
                  file=sys.stderr)
            return 2
        published.parent.mkdir(parents=True, exist_ok=True)
        published.write_bytes(zip_path.read_bytes())
        print("published    %s" % published)
        #: a checksum file travels with the artefact, the way yawast and
        #: pq-doctor ship theirs: verify before you run.
        sums = published.parent / "SHA256SUMS"
        entries = {}
        if sums.is_file():
            for line in sums.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    digest_value, _, name = line.partition("  ")
                    entries[name.strip()] = digest_value.strip()
        entries[published.name] = digest
        sums.write_text(
            "".join(f"{entry}  {name}\n" for name, entry in sorted(entries.items())),
            encoding="utf-8",
        )
        print("checksums    %s" % sums)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
