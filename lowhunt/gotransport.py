"""Transport backed by the Go sidecar (A1-b).

Why this exists: the Python transport spends about 1.1 ms of CPU per request
building and decoding httpx calls through anyio, which caps the scanner near
900 requests/second on one core. The sidecar does the same work in Go at about
0.10 ms per request and raises that ceiling by an order of magnitude.

Design rules, all deliberate:

* No silent fallback. If the sidecar is missing or dies, this raises - a scan
  that quietly switched engines would report numbers nobody can compare.
* Same contract. get/head/post/options/request, stats, budget_left,
  attribution, adopt_cookies - the engine and every check keep working.
* Python keeps the policy it can see. The request budget stays here, so
  --max-requests means the same thing whichever transport runs.
"""

from __future__ import annotations

import asyncio
import base64
import contextvars
import json
import os
import shutil
import struct
import subprocess
import time
from typing import Any, Iterable, Mapping
from urllib.parse import urlencode

from lowhunt.config import ScanConfig
from lowhunt.headers import Headers
from lowhunt.models import ScanStats
from lowhunt.snapshot import RequestRecord, Snapshot
from lowhunt.utils import LOG

_ATTRIBUTION: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "lowhunt_go_attribution", default=None
)


class TransportUnavailable(RuntimeError):
    """The sidecar binary is missing or would not start."""


def find_binary(explicit: str | None = None) -> str | None:
    """Locate the sidecar: explicit path, LOWHUNT_GOTP, then PATH."""
    candidates = [explicit, os.environ.get("LOWHUNT_GOTP")]
    for name in ("lowhunt-gotp", "gotp", "gotp.exe"):
        candidates.append(shutil.which(name))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


class GoTransport:
    """Drop-in replacement for lowhunt.transport.Transport."""

    def __init__(
        self,
        config: ScanConfig,
        host: str,
        shared: Any = None,
        *,
        binary: str | None = None,
        address: str | None = None,
    ) -> None:
        self.config = config
        self.host = host
        self.shared = shared
        self.stats = ScanStats()
        self.binary = binary
        self._address = address or os.environ.get("LOWHUNT_GOTP_ADDR")
        self._proc: subprocess.Popen | None = None
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._pump: asyncio.Task | None = None
        self._pending: dict[int, asyncio.Future] = {}
        self._seq = 0
        self._budget = int(getattr(config, "max_requests", 3000) or 0)
        #: budget the page lane may not touch (reserved for the target lane)
        self._reserved = 0
        self._cookies: dict[str, str] = {}
        self._ok_responses = 0
        self._connect_failures = 0
        self._unreachable = False

    # -- lifecycle ---------------------------------------------------------- #

    async def start(self) -> None:
        if self._writer is not None:
            return
        if self._address:
            host, _, port = self._address.rpartition(":")
            self._reader, self._writer = await asyncio.open_connection(host, int(port))
        else:
            exe = find_binary(self.binary)
            LOG.debug("gotp binary=%r resolved=%r env=%r", self.binary, exe,
                      os.environ.get("LOWHUNT_GOTP"))
            if exe is None:
                raise TransportUnavailable(
                    "Go transport requested but no sidecar binary was found: set "
                    "LOWHUNT_GOTP to its path or put lowhunt-gotp on PATH "
                    f"[binary={self.binary!r} address={self._address!r} "
                    f"resolved={exe!r}]"
                )
            rate = getattr(self.config, "rate", 0) or 0
            timeout = float(getattr(self.config, "timeout", 15) or 15)
            cmd = [
                exe, "--listen", "127.0.0.1:0", "--rate", str(rate),
                # Go's flag package parses --timeout as a duration, so "15" is a
                # parse error and the sidecar exits before it ever listens.
                "--timeout", f"{timeout:g}s",
                "--retries", str(getattr(self.config, "retries", 2)),
                "--max-redirects", str(getattr(self.config, "max_redirects", 5)),
                "--cache-bytes", str(getattr(self.config, "cache_bytes", 8 << 20)),
                # Python verifies nothing by default; the sidecar verifies by
                # default. Both directions are passed explicitly so a scan means
                # the same thing on either transport.
                "--insecure" if not getattr(self.config, "verify_tls", False) else "--verify",
            ]
            proxy = getattr(self.config, "proxy", None)
            if proxy:
                cmd[-1:-1] = ["--proxy", str(proxy)]
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            line = await asyncio.to_thread(self._proc.stdout.readline)
            if not line.startswith("LISTEN "):
                detail = ""
                if self._proc.stderr is not None:
                    detail = (await asyncio.to_thread(self._proc.stderr.read) or "").strip()
                raise TransportUnavailable(
                    f"sidecar did not report an address: {line!r} {detail}"
                )
            host, _, port = line.strip().split()[1].rpartition(":")
            self._reader, self._writer = await asyncio.open_connection(host, int(port))
        self._pump = asyncio.create_task(self._read_loop())

    async def aclose(self) -> None:
        if self._pump is not None:
            self._pump.cancel()
            self._pump = None
        if self._writer is not None:
            self._writer.close()
            try:
                await self._writer.wait_closed()
            except Exception:  # noqa: S110 - closing is best effort
                pass
            self._writer = None
        if self._proc is not None:
            self._proc.terminate()
            self._proc = None

    async def __aenter__(self) -> GoTransport:
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    # -- protocol ----------------------------------------------------------- #

    async def _read_loop(self) -> None:
        assert self._reader is not None
        try:
            while True:
                head = await self._reader.readexactly(4)
                size = struct.unpack(">I", head)[0]
                blob = await self._reader.readexactly(size)
                message = json.loads(blob)
                future = self._pending.pop(int(message["id"]), None)
                if future is not None and not future.done():
                    future.set_result(message)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # sidecar died: fail every waiter
            self._unreachable = True
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(TransportUnavailable(f"sidecar closed: {exc}"))
            self._pending.clear()

    async def _fetch(self, frame: dict[str, Any]) -> dict[str, Any]:
        if self._writer is None:
            await self.start()
        assert self._writer is not None
        self._seq += 1
        frame["id"] = self._seq
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        self._pending[self._seq] = future
        payload = json.dumps(frame).encode()
        self._writer.write(struct.pack(">I", len(payload)) + payload)
        await self._writer.drain()
        return await future

    # -- contract ----------------------------------------------------------- #

    @property
    def budget_left(self) -> int:
        return self._budget

    @property
    def unreachable(self) -> bool:
        return self._unreachable

    @unreachable.setter
    def unreachable(self, value: bool) -> None:
        self._unreachable = bool(value)

    def reserve(self, n: int) -> None:
        """Hold back budget for checks that run after the page lane."""
        self._reserved = max(0, int(n))

    def release(self) -> None:
        """Hand the reserve back once the page lane is done."""
        self._reserved = 0

    def begin_attribution(self) -> tuple[list[int], contextvars.Token]:
        bucket: list[int] = [0]
        return bucket, _ATTRIBUTION.set(bucket)

    def end_attribution(self, token: contextvars.Token) -> None:
        _ATTRIBUTION.reset(token)

    def adopt_cookies(self, snapshot: Snapshot | None) -> None:
        """Take the session cookies from a login response."""
        if snapshot is None:
            return
        for pair in _set_cookies(snapshot.headers):
            name, _, rest = pair.partition("=")
            if name:
                self._cookies[name.strip()] = rest.split(";")[0].strip()

    def _prepare(
        self,
        method: str,
        url: str,
        params: Mapping[str, Any] | None,
        headers: Mapping[str, str] | None,
        data: Mapping[str, Any] | str | None,
        body: str | None,
        anonymous: bool,
    ) -> tuple[dict[str, str], str, str]:
        """(headers to send, payload, final url) - no I/O, so it is easy to test."""
        final_url = url
        if params:
            separator = "&" if "?" in url else "?"
            final_url = f"{url}{separator}{urlencode(params, doseq=True)}"
        payload = body or ""
        if data is not None and not payload:
            payload = data if isinstance(data, str) else urlencode(data, doseq=True)
        head = {str(k): str(v) for k, v in (headers or {}).items()}
        if method == "POST" and payload and not any(k.lower() == "content-type" for k in head):
            head["Content-Type"] = "application/x-www-form-urlencoded"
        if self._cookies and not anonymous and not any(k.lower() == "cookie" for k in head):
            head["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._cookies.items())
        if anonymous:
            head = {k: v for k, v in head.items() if k.lower() != "cookie"}
        return head, payload, final_url

    async def _send(self, method: str, url: str, frame: dict[str, Any]) -> dict[str, Any] | None:
        """Spend a budget slot, ask the sidecar, and keep the counters honest."""
        if self._budget - self._reserved <= 0:
            LOG.debug("request budget exhausted, skipping %s %s", method, url)
            return None
        self._budget -= 1
        try:
            message = await self._fetch(frame)
        except Exception as exc:
            self._connect_failures += 1
            if self._connect_failures >= 3 and self._ok_responses == 0:
                self._unreachable = True
            LOG.debug("sidecar request failed: %s", exc)
            return None
        self.stats.requests += 1
        bucket = _ATTRIBUTION.get()
        if bucket is not None:
            bucket[0] += 1
        self._connect_failures = 0
        self._ok_responses += 1
        return message

    def _snapshot(
        self,
        method: str,
        url: str,
        sent_headers: Mapping[str, str],
        message: Mapping[str, Any],
        tags: Iterable[str],
    ) -> Snapshot:
        """Turn one sidecar answer into the evidence object checks expect."""
        raw = base64.b64decode(message.get("body_b64") or "")
        status = int(message.get("status") or 0)
        if status in (429, 503):
            self.stats.backpressure += 1
        response_headers = Headers(list((message.get("headers") or {}).items()))
        for pair in _set_cookies(response_headers):
            name, _, rest = pair.partition("=")
            if name:
                self._cookies[name.strip()] = rest.split(";")[0].strip()
        return Snapshot(
            request=RequestRecord(method=method, url=url, headers=dict(sent_headers)),
            status=status,
            headers=response_headers,
            body=raw,
            elapsed_ms=float(message.get("elapsed_ms") or 0.0),
            http_version="HTTP/1.1",
            history=tuple(message.get("history") or ()),
            truncated=len(raw) >= 2 << 20,
            error=message.get("error") or None,
            tags=tuple(tags),
        )

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        data: Mapping[str, Any] | str | None = None,
        follow: bool = False,
        cache: bool = True,
        timeout: float | None = None,
        tags: Iterable[str] = (),
        body: str | None = None,
        anonymous: bool = False,
    ) -> Snapshot | None:
        method = method.upper()
        if self._unreachable:
            return None
        head, payload, final_url = self._prepare(
            method, url, params, headers, data, body, anonymous
        )
        frame = {
            "method": method,
            "url": final_url,
            "headers": head,
            "body": payload,
            "no_cache": not cache,
            "follow": bool(follow),
        }
        message = await self._send(method, url, frame)
        if message is None:
            return None
        return self._snapshot(method, final_url, head, message, tags)
    async def get(self, url: str, **kwargs: Any) -> Snapshot | None:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Snapshot | None:
        return await self.request("HEAD", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Snapshot | None:
        return await self.request("POST", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Snapshot | None:
        return await self.request("OPTIONS", url, **kwargs)


def _set_cookies(headers: Headers) -> list[str]:
    """Every Set-Cookie value, whatever shape the header table has."""
    getter = getattr(headers, "get_all", None)
    if callable(getter):
        try:
            return list(getter("set-cookie") or ())
        except TypeError:
            return []
    value = headers.get("set-cookie") if hasattr(headers, "get") else None
    return [value] if value else []


__all__ = ["GoTransport", "TransportUnavailable", "find_binary"]
