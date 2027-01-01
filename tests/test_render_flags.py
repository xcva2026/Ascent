"""Render must follow the scan's own network settings."""

from __future__ import annotations

from lowhunt.render import Renderer


def _command(renderer: Renderer, url: str = "http://x.test/") -> list[str]:
    """The argv the renderer would run, without launching anything."""
    renderer.browser = "edge.exe"   # skip the filesystem look-up
    captured: list[list[str]] = []

    class _FakeProc:
        returncode = 0

        async def communicate(self, *a, **k):
            return b"<html><body>ok</body></html>", b""

    async def fake_exec(*args, **kwargs):
        captured.append(list(args))
        return _FakeProc()

    import lowhunt.render as module

    original = module.asyncio.create_subprocess_exec
    module.asyncio.create_subprocess_exec = fake_exec
    try:
        import asyncio

        asyncio.run(renderer.dom(url))
    finally:
        module.asyncio.create_subprocess_exec = original
    return captured[0] if captured else []


def test_plain_run_has_no_tls_or_proxy_flags():
    argv = _command(Renderer(browser="edge.exe", budget=1))
    assert "--ignore-certificate-errors" not in argv
    assert not any(arg.startswith("--proxy-server=") for arg in argv)


def test_insecure_mirrors_verify_tls_off():
    argv = _command(Renderer(browser="edge.exe", budget=1, insecure=True))
    assert "--ignore-certificate-errors" in argv


def test_proxy_is_passed_to_the_browser():
    argv = _command(Renderer(browser="edge.exe", budget=1, proxy="http://10.0.0.1:8080"))
    assert "--proxy-server=http://10.0.0.1:8080" in argv
