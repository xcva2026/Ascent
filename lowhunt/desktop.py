"""Launch the Electron shell with the environment it actually needs.

The shell itself is `desktop/main.js`; this module exists because two things bite
before any JavaScript runs, and both of them look like a broken app rather than a
host problem:

* **an unwritable temp directory.** Chromium dies at start-up with 0xC0000005 when
  `TEMP` cannot be written - no message, no window. Measured on this machine: the
  same app runs to completion once TEMP/TMP/TMPDIR point at a writable directory.
* **an unavailable OS sandbox.** The same exit code (or 0x80000003) shows up when
  the platform sandbox cannot be created; `--no-sandbox` is then required.

So the launcher picks a writable temp, gives Chromium its own user-data dir, tries
once, and retries with `--no-sandbox` only if the first attempt died at start-up.
It never hides the second attempt: the operator is told which mode is running.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

#: exit codes Chromium uses when it cannot initialise at all
CRASH_CODES = (0xC0000005, 0x80000003)

_NAMES = ("electron.exe", "electron")


def repo_root() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent


def find_electron(explicit: str | None = None) -> str | None:
    """Explicit path, then LOWHUNT_ELECTRON, then node_modules, then PATH."""
    for candidate in (explicit, os.environ.get("LOWHUNT_ELECTRON")):
        if candidate:
            path = pathlib.Path(candidate)
            if path.is_dir():
                for name in _NAMES:
                    if (path / name).exists():
                        return str(path / name)
                nested = path / "dist"
                for name in _NAMES:
                    if (nested / name).exists():
                        return str(nested / name)
            if path.exists():
                return str(path)
    for base in (repo_root(), pathlib.Path.cwd()):
        nested = base / "node_modules" / "electron" / "dist"
        for name in _NAMES:
            candidate = nested / name
            if candidate.exists():
                return str(candidate)
    for name in _NAMES:
        found = shutil.which(name)
        if found:
            return found
    return None


def _writable(directory: pathlib.Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".lowhunt-write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return True
    except OSError:
        return False


def launch(
    *,
    electron: str | None = None,
    port: str = "8808",
    no_sandbox: bool = False,
    extra: list[str] | None = None,
) -> int:
    binary = find_electron(electron)
    if not binary:
        print(
            "lowhunt desktop: no Electron runtime found.\n"
            "  install it (npm i -D electron) or point LOWHUNT_ELECTRON at the binary.",
            file=sys.stderr,
        )
        return 2

    desktop = repo_root() / "desktop"
    if not (desktop / "main.js").exists():
        print(f"lowhunt desktop: {desktop} has no main.js", file=sys.stderr)
        return 2

    # Chromium reads the temp location before any of our code runs, so it has to be
    # right in the child's environment. Fall back to a directory beside the repo when
    # the system temp is not writable (the case that produced the silent 0xC0000005).
    temp = pathlib.Path(tempfile.gettempdir())
    if not _writable(temp):
        temp = repo_root() / ".lowhunt-desktop"
        _writable(temp)
        print(f"lowhunt desktop: system temp is not writable, using {temp}", file=sys.stderr)

    profile = temp / "profile"
    profile.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env.pop("ELECTRON_RUN_AS_NODE", None)      # plain Node cannot host the shell
    env.update({"TEMP": str(temp), "TMP": str(temp), "TMPDIR": str(temp),
                "LOWHUNT_PORT": port})

    base = [binary, f"--user-data-dir={profile}"]
    if no_sandbox:
        base.append("--no-sandbox")
    base.append(str(desktop))
    if extra:
        base.extend(extra)

    while True:
        try:
            code = subprocess.call(base, env=env)
        except FileNotFoundError:
            print(f"lowhunt desktop: cannot execute {binary}", file=sys.stderr)
            return 2
        if code in CRASH_CODES and "--no-sandbox" not in base:
            print(
                "lowhunt desktop: Electron could not start (platform sandbox unavailable);\n"
                "  retrying with --no-sandbox for this session.",
                file=sys.stderr,
            )
            base.insert(1, "--no-sandbox")
            continue
        return code


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="lowhunt desktop", description=__doc__.splitlines()[0])
    parser.add_argument("--electron", default=None, help="path to the Electron binary")
    parser.add_argument("--port", default="8808", help="console port the shell should load")
    parser.add_argument("--no-sandbox", action="store_true",
                        help="pass --no-sandbox (needed where the OS sandbox is unavailable)")
    namespace, rest = parser.parse_known_args(argv)
    return launch(electron=namespace.electron, port=namespace.port,
                  no_sandbox=namespace.no_sandbox, extra=rest)


if __name__ == "__main__":
    raise SystemExit(main())
