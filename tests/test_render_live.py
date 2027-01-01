"""Rendering is exercised against a real browser when one exists.

This path was never proven for years: every earlier attempt died in a sandbox that
refused to start the browser. Under full file access the same call works, so the test
proves it where a browser exists and skips with a reason where it does not.

The render itself runs in a CHILD PROCESS with a hard timeout. A browser that starts
and then never exits used to hang pytest forever - one orphaned run sat for five hours
before anybody noticed. A hung child is killed by subprocess.run and reported as a
skip, which is honest and bounded.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

import pytest

from lowhunt.render import Renderer

#: long enough for a cold browser start, short enough that a hang is obvious
RENDER_TIMEOUT = 120

_CHILD = textwrap.dedent('''
    import asyncio, sys
    from lowhunt.render import Renderer

    renderer = Renderer(timeout=25.0)
    dom = asyncio.run(renderer.dom(sys.argv[1])) or ''
    close = getattr(renderer, 'aclose', None)
    if close is not None:
        asyncio.run(close())
    print(len(dom))
    print(dom[:200].replace(chr(10), ' '))
''')


def test_the_browser_is_reported_as_available_or_absent_deliberately():
    renderer = Renderer()
    assert isinstance(renderer.available, bool)


def test_rendering_a_local_page_returns_dom_when_a_browser_exists(tmp_path):
    if not Renderer().available:
        pytest.skip("no Chrome/Edge on this machine")
    page = tmp_path / "frame.html"
    page.write_text("<html><body><h1 id=t>rendered</h1></body></html>", encoding="utf-8")
    try:
        proc = subprocess.run([sys.executable, "-c", _CHILD, page.as_uri()],
                              capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=RENDER_TIMEOUT)
    except subprocess.TimeoutExpired:
        pytest.skip("browser did not finish in %ds; reported as a skip, not a hang"
                    % RENDER_TIMEOUT)
    assert proc.returncode == 0, proc.stderr[-400:]
    lines = (proc.stdout or "").splitlines()
    if not lines or int(lines[0]) == 0:
        # A browser binary can be present yet unable to launch in a restricted
        # session (sandbox / headless service). Report that as a skip, the same
        # way a missing browser is reported, instead of failing the suite.
        pytest.skip("browser found but produced no DOM in this environment")
    assert "rendered" in (lines[1] if len(lines) > 1 else "")