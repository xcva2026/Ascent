"""A picture of what the page looked like, taken by the browser itself.

Visual evidence answers a question text cannot: "was the payload actually rendered, or
did the server escape it?" A screenshot is a claim about pixels, so it needs the same
discipline as any other evidence - the browser must have loaded this URL, the file must
be non-empty, and its sha256 goes into the package so a later edit is visible.

Chromium can do this without a CDP session: --screenshot writes one PNG and exits. That
is less capable than driving the protocol (no waiting for a selector, no cookies) and it
is also less likely to hang, which matters because this runs inside a scan.
"""

from __future__ import annotations

import hashlib
import pathlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Callable

from lowhunt.render import find_browser

__all__ = ["Shot", "capture"]

#: A screenshot that is smaller than this is a blank page or a browser error.
MIN_BYTES = 1024


@dataclass
class Shot:
    url: str
    path: str = ""
    sha256: str = ""
    bytes: int = 0
    ok: bool = False
    reason: str = ""

    def as_dict(self) -> dict:
        return {"url": self.url, "path": self.path, "sha256": self.sha256,
                "bytes": self.bytes, "ok": self.ok, "reason": self.reason}


def capture(url: str, dest: str | pathlib.Path, *, browser: str = "",
            timeout: float = 40.0, width: int = 1280, height: int = 900,
            insecure: bool = False,
            run: Callable[..., subprocess.CompletedProcess] | None = None) -> Shot:
    """Take one screenshot. Never raises: a browser that cannot run is a reason."""
    shot = Shot(url=url)
    binary = browser or find_browser("")
    if not binary:
        shot.reason = "no Chromium-family browser found"
        return shot
    # Absolute: Chromium resolves --screenshot against its own working directory, and a
    # relative path silently lands somewhere else (it did, once).
    target = pathlib.Path(dest).resolve()
    # Chromium refuses to write when the target is a directory or has no extension,
    # and exits 0, which used to read as "the browser exited without writing a file".
    if target.is_dir():
        from lowhunt.utils import slugify

        target = target / ("shot-" + slugify(url, 40) + ".png")
    elif not target.suffix:
        target = target.with_suffix(".png")
    target.parent.mkdir(parents=True, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="lowhunt-shot-")
    command = [binary, "--headless=new", "--disable-gpu", "--no-sandbox",
               "--disable-extensions", "--hide-scrollbars",
               "--window-size=%d,%d" % (width, height),
               "--virtual-time-budget=4000",
               "--user-data-dir=" + profile,
               "--screenshot=" + str(target), url]
    if insecure:
        command.insert(-1, "--ignore-certificate-errors")
    runner = run or subprocess.run
    try:
        runner(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
               timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        shot.reason = "%s: %s" % (type(error).__name__, error)
        shutil.rmtree(profile, ignore_errors=True)
        return shot
    shutil.rmtree(profile, ignore_errors=True)
    if not target.is_file():
        shot.reason = "the browser exited without writing a file"
        return shot
    payload = target.read_bytes()
    if len(payload) < MIN_BYTES:
        shot.reason = "the screenshot is %d bytes; that is a blank page" % len(payload)
        return shot
    shot.path = str(target)
    shot.bytes = len(payload)
    shot.sha256 = hashlib.sha256(payload).hexdigest()
    shot.ok = True
    return shot
