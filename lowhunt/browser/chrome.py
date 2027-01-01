"""Rendering a page with a real browser (F1).

Some pages build their content in JavaScript; a plain GET sees an empty shell.
The honest way to read them is a browser, and the cheapest browser interface that
needs no dependency is the command line: headless Chrome can print the rendered
DOM to stdout.

Guarded on purpose - no browser found means a clear error, never a silently
downgraded scan that claims to have rendered anything.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile

#: Where Chrome/Edge usually live on Windows, macOS and Linux.
CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


class BrowserUnavailable(RuntimeError):
    """No browser binary was found (or it could not be started)."""


def find_chrome(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit if os.path.exists(explicit) else None
    from_env = os.environ.get("CHROME_PATH")
    if from_env and os.path.exists(from_env):
        return from_env
    for name in ("chrome", "google-chrome", "chromium", "chromium-browser", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in CANDIDATES:
        if os.path.exists(candidate):
            return candidate
    return None


def render(url: str, *, chrome: str | None = None, timeout: float = 25.0,
           extra_args: tuple[str, ...] = ()) -> str:
    """Return the rendered DOM for url. Raises BrowserUnavailable when it cannot."""
    binary = find_chrome(chrome)
    if not binary:
        raise BrowserUnavailable(
            "no Chrome/Chromium found; set CHROME_PATH or pass --chrome PATH"
        )
    # A throwaway profile keeps the browser out of the user profile directory:
    # without it Chrome on Windows tries to write to %APPDATA% and dies on the
    # crashpad handler when that path is not writable.
    profile = tempfile.mkdtemp(prefix="lowhunt-browser-")
    args = [
        binary, "--headless=new", "--disable-gpu", "--no-sandbox",
        "--no-first-run", "--no-default-browser-check",
        "--disable-breakpad", "--disable-crash-reporter",
        "--user-data-dir=" + profile,
        "--virtual-time-budget=5000", "--dump-dom", url,
    ]
    args.extend(extra_args)
    try:
        done = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BrowserUnavailable(f"browser failed: {exc}") from exc
    if done.returncode != 0 and not done.stdout:
        detail = (done.stderr or b"").decode("utf-8", "replace")[:200]
        raise BrowserUnavailable(f"browser exited {done.returncode}: {detail}")
    return done.stdout.decode("utf-8", "replace")


__all__ = ["BrowserUnavailable", "CANDIDATES", "find_chrome", "render"]