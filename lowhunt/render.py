"""Render a page in a real browser before parsing it.

A single-page app ships an empty shell; its links and forms exist only after
JavaScript runs. Parsing the shell finds nothing, which is why an SPA yields
about half the findings the same content yields when server-rendered.

Design rules, learned the hard way:

* **off by default** - a browser launch per page costs 1-2 seconds, and most
  sites do not need it;
* **always degradable** - no browser, a crash, a timeout: return None and let
  the caller parse the raw HTML. Rendering must never turn a scan into a
  shorter one;
* **bounded** - ``render_max`` pages per target, then it stops asking.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import socket
import tempfile
import time

from lowhunt.utils import LOG

#: Where a Chromium-family browser usually lives on Windows.
_WINDOWS_CANDIDATES = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
)


def find_browser(explicit: str = "") -> str:
    """Path to a Chromium-family browser, or an empty string."""
    if explicit:
        return explicit if os.path.isfile(explicit) else ""
    for name in ("msedge", "chrome", "chromium", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    for path in _WINDOWS_CANDIDATES:
        if os.path.isfile(path):
            return path
    return ""


#: One cap for the whole process. A Renderer is created per target, so a
#: per-instance semaphore would bound nothing: six concurrent targets were
#: measured at 105 browser processes.
_LIMITERS: dict[int, asyncio.Semaphore] = {}


def _limiter(limit: int) -> asyncio.Semaphore:
    semaphore = _LIMITERS.get(limit)
    if semaphore is None:
        semaphore = asyncio.Semaphore(limit)
        _LIMITERS[limit] = semaphore
    return semaphore


class Renderer:
    """Page-in, rendered-DOM-out, with a hard page budget."""

    def __init__(
        self, browser: str = "", budget: int = 20, timeout: float = 25.0,
        insecure: bool = False,
        proxy: str = "",
        limit: int = 2,
        cookies=None,
    ) -> None:
        self.browser = find_browser(browser)
        self.budget = max(0, int(budget))
        self.timeout = float(timeout)
        #: mirror the transport's TLS policy. Scanning a self-signed site with
        #: verify_tls off and then refusing to render it means --render quietly
        #: does nothing on exactly the internal targets that need it most.
        self.insecure = bool(insecure)
        #: the browser does not inherit the transport's proxy, so a proxy-only
        #: network would send render traffic around it (or fail outright).
        self.proxy = proxy or ""
        #: how many browsers may run at once, process-wide
        self.limit = max(1, int(limit))
        #: the scanner's session jar, injected through DevTools when non-empty
        self.cookies = dict(cookies or {})
        self.rendered = 0
        self.failed = 0
        #: filled by the last render; read by dom_with_requests
        self.last_requests: list[str] = []

    @property
    def available(self) -> bool:
        return bool(self.browser) and self.budget - self.rendered > 0

    async def dom_with_requests(self, url: str) -> tuple[str | None, tuple[str, ...]]:
        """Render, and also return the URLs the page fetched while rendering.

        A single-page application loads its data through XHR, so the rendered DOM
        contains the values but not the endpoints. The CDP network events do name
        them, and those endpoints are the parameters the crawler otherwise never
        sees.
        """
        dom = await self.dom(url)
        return dom, tuple(self.last_requests)

    async def dom(self, url: str) -> str | None:
        """Rendered HTML for one page, or None to keep the raw response."""
        if not self.available:
            return None
        async with _limiter(self.limit):
            return await self._render(url)

    async def _render(self, url: str) -> str | None:
        self.rendered += 1
        if self.cookies:
            return await self._render_with_session(url)
        profile = tempfile.mkdtemp(prefix="lowhunt-render-")
        command = [
            self.browser,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-extensions",
            "--virtual-time-budget=4000",
        ]
        if self.insecure:
            command.append("--ignore-certificate-errors")
        if self.proxy:
            command.append("--proxy-server=" + self.proxy)
        command += [
            "--user-data-dir=" + profile,
            "--dump-dom",
            url,
        ]
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                out, _ = await asyncio.wait_for(process.communicate(), timeout=self.timeout)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                self.failed += 1
                LOG.warning("render timed out after %.0fs: %s", self.timeout, url)
                return None
        except (OSError, ValueError) as exc:
            self.failed += 1
            LOG.warning("render failed for %s: %s", url, exc)
            return None
        finally:
            shutil.rmtree(profile, ignore_errors=True)
        html = (out or b"").decode("utf-8", "replace")
        if "<" not in html or len(html) < 40:
            self.failed += 1
            LOG.debug("render produced nothing usable for %s", url)
            return None
        return html

    # -- session-aware rendering (A5) -------------------------------------- #

    async def _render_with_session(self, url: str) -> str | None:
        """Render with the scanner's cookies injected through DevTools.

        --dump-dom cannot set cookies, and the profile store is encrypted, so a
        logged-in SPA rendered the anonymous shell. This path drives DevTools
        instead: launch with a debug port, set the jar, navigate, read the DOM.
        Any failure returns None so the caller keeps the raw response.
        """
        from urllib.parse import urlsplit

        profile = tempfile.mkdtemp(prefix="lowhunt-render-")
        port = _free_port()
        command = [self.browser, "--headless=new", "--disable-gpu", "--no-sandbox",
                   "--disable-extensions", "--remote-debugging-port=%d" % port,
                   "--user-data-dir=" + profile, "about:blank"]
        if self.insecure:
            command.append("--ignore-certificate-errors")
        if self.proxy:
            command.append("--proxy-server=" + self.proxy)
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *command, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL)
            ws_url = await asyncio.to_thread(_wait_for_devtools, port, self.timeout)
            LOG.debug("render: devtools target %s", ws_url)
            if not ws_url:
                self.failed += 1
                LOG.warning("render: devtools never came up for %s", url)
                return None
            html = await asyncio.to_thread(
                self._drive, ws_url, url, urlsplit(url).scheme + "://" + urlsplit(url).netloc)
        except (OSError, ValueError) as exc:
            self.failed += 1
            LOG.warning("render with session failed for %s: %s", url, exc)
            return None
        finally:
            if process is not None:
                try:
                    process.kill()
                    await process.wait()
                except (OSError, ProcessLookupError):
                    pass
            shutil.rmtree(profile, ignore_errors=True)
        if not html or len(html) < 40:
            self.failed += 1
            return None
        return html

    def _drive(self, ws_url: str, url: str, origin: str) -> str:
        """Blocking part: set cookies, navigate, read outerHTML."""
        from lowhunt.browser.cdp import CDP

        client = CDP(ws_url, timeout=self.timeout)
        try:
            client.call("Network.enable")
            accepted = client.set_cookies(self.cookies, origin)
            LOG.debug("render: %d/%d cookie(s) accepted for %s",
                      accepted, len(self.cookies), origin)
            client.call("Page.enable")
            client.call("Page.navigate", url=url)
            deadline = time.time() + self.timeout
            while time.time() < deadline:
                state = client.call("Runtime.evaluate",
                                    expression="document.readyState",
                                    returnByValue=True).get("result", {})
                if state.get("result", {}).get("value") == "complete":
                    break
                time.sleep(0.2)
            html = client.evaluate("document.documentElement.outerHTML")
            self.last_requests = requests_from(client.take_events())
            return html
        finally:
            client.close()


#: Requests one render may contribute. A dashboard can fire hundreds; the point is
#: to learn the endpoints, not to replay the whole application.
MAX_REQUESTS = 40


def requests_from(events: list[dict]) -> list[str]:
    """HTTP(S) URLs named by Network.requestWillBeSent events, deduplicated."""
    out: list[str] = []
    for event in events:
        if event.get("method") != "Network.requestWillBeSent":
            continue
        url = str((event.get("params") or {}).get("request", {}).get("url") or "")
        if not url.startswith(("http://", "https://")):
            continue
        out.append(url)
        if len(out) >= MAX_REQUESTS:
            break
    return list(dict.fromkeys(out))


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_for_devtools(port: int, timeout: float) -> str:
    """The page target's WebSocket URL once DevTools answers, else empty."""
    import json
    import urllib.request

    deadline = time.time() + min(timeout, 15.0)
    while time.time() < deadline:
        #: ask for a fresh tab first: the id /json/list reports can be stale by the
        #: time we connect (a 404 on the upgrade, which is what happened here first)
        for request in (urllib.request.Request("http://127.0.0.1:%d/json/new?about:blank"
                                              % port, method="PUT"),
                        "http://127.0.0.1:%d/json/list" % port):
            try:
                with urllib.request.urlopen(request, timeout=2) as response:
                    payload = json.loads(response.read() or b"{}")
            except (OSError, ValueError):
                continue
            targets = payload if isinstance(payload, list) else [payload]
            for target in targets:
                if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
                    return target["webSocketDebuggerUrl"]
        time.sleep(0.3)
    return ""


__all__ = ["Renderer", "find_browser"]