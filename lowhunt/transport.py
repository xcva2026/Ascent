"""The HTTP state machine: politeness, economy, and evidence capture.

Everything that decides *whether* and *how often* a request happens lives here,
so no check has to reimplement rate limiting or deduplication:

1. **Safety** - a hard request budget per target; exhausted budget returns
   ``None`` instead of raising, so callers stay linear.
2. **Politeness** - a global token bucket (self-tuning, see
   :mod:`lowhunt.ratelimit`) plus a concurrency semaphore.
3. **Economy** - a byte-bounded LRU cache for completed responses, and
   singleflight so two coroutines racing on the same URL share one socket.
4. **Evidence** - every exchange becomes an immutable
   :class:`~lowhunt.snapshot.Snapshot`.

Value objects live in :mod:`lowhunt.headers` and :mod:`lowhunt.snapshot` and are
re-exported here for backwards compatibility.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import json
import time
from collections import OrderedDict
from typing import Any, Iterable, Mapping
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from lowhunt.config import ScanConfig
from lowhunt.errors import TransportError
from lowhunt.headers import EMPTY_HEADERS, Headers
from lowhunt.models import ScanStats
from lowhunt.budget import BudgetLedger
from lowhunt.ratelimit import TokenBucket
from lowhunt.snapshot import RequestRecord, Snapshot
from lowhunt.utils import LOG

#: statuses that mean "slow down", as opposed to "this path is wrong"
_BACKPRESSURE = frozenset({429, 503})

#: Per-task send counter. The engine sets one before running a check and reads it
#: afterwards, so a check is charged for *its own* sends only. Subtracting the
#: global counter instead charged a check for whatever its neighbours sent while
#: it was awaiting - which is why "requests per check" used to exceed the total.
_ATTRIBUTION: contextvars.ContextVar[list[int] | None] = contextvars.ContextVar(
    "lowhunt_attribution", default=None
)


class Transport:
    """Shared HTTP client. One instance per scan target."""

    def __init__(
        self,
        config: ScanConfig,
        target_host: str = "",
        *,
        shared: "BudgetLedger | None" = None,
    ) -> None:
        self.config = config
        self.target_host = target_host
        self.stats = ScanStats()
        self._sem = asyncio.Semaphore(config.concurrency)
        #: How many permits the current task already holds for a burst. Requests
        #: made inside a burst skip the semaphore: their slots were reserved up
        #: front, so they run together or not at all.
        self._burst = contextvars.ContextVar("lowhunt_burst", default=0)
        # A batch passes one ledger to every transport, so the rate limit and the
        # request ceiling are promises kept for the batch instead of per target.
        self._ledger = shared
        self._bucket = shared.bucket if shared is not None else TokenBucket(config.rate, config.burst)
        #: Identity headers chosen for this target (U2). Config is a frozen property,
        #: so the chosen identity lives here and is merged when the client is built.
        self._identity: dict[str, str] = {}
        self._cache: OrderedDict[tuple[str, str, str], Snapshot] = OrderedDict()
        self._cache_bytes = 0
        self._disk_cache = None
        if getattr(config, "cache_db", "") and getattr(config, "cache_ttl", 0.0) > 0:
            from lowhunt.cache import DiskCache

            self._disk_cache = DiskCache(config.cache_db, ttl=config.cache_ttl)
        self._inflight: dict[tuple[str, str, str], asyncio.Future] = {}
        self._guard: asyncio.Lock | None = None
        self._client: httpx.AsyncClient | None = None
        self._anon_client: httpx.AsyncClient | None = None
        self._budget_left = config.max_requests
        self._budget_lock: asyncio.Lock | None = None
        self._recent: list[Snapshot] = []
        self._recent_cap = 200
        #: every exchange, when config.har_path asks for a replayable log
        self._har: list[Snapshot] = []
        self._ok_streak = 0
        #: consecutive connection refusals, reset by any successful exchange
        self._connect_failures = 0
        #: successful exchanges so far; the breaker only trips while this is 0
        self._ok_responses = 0
        #: budget the page lane may not touch (reserved for the target lane)
        self._reserved = 0
        #: wall clock at construction, for the rate curve
        self._clock = time.perf_counter()
        self._last_sample = -1.0

    # -- lifecycle --------------------------------------------------------- #

    async def __aenter__(self) -> "Transport":
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    def apply_identity(self, host: str) -> dict[str, str]:
        """Choose one browser identity for this target and use it from now on.

        Called before the first request; if a client already exists it is dropped so
        the new headers are not silently ignored.
        """
        from lowhunt import identity

        self._identity = identity.headers_for(host, {})
        if self._client is not None:
            self._client = None
        return self._identity

    def _client_kwargs(self, *, with_cookies: bool) -> dict[str, Any]:
        limits = httpx.Limits(
            max_connections=max(4, self.config.concurrency * 2),
            max_keepalive_connections=max(2, self.config.concurrency),
        )
        timeout = httpx.Timeout(self.config.timeout, connect=self.config.connect_timeout)
        headers = dict(self.config.base_headers)
        if self._identity:
            headers.update(self._identity)
        kwargs: dict[str, Any] = {
            "headers": headers,
            "timeout": timeout,
            "limits": limits,
            "follow_redirects": False,
            "verify": self.config.verify_tls,
            "http2": False,
            "trust_env": False,
        }
        if with_cookies and self.config.cookies:
            kwargs["cookies"] = dict(self.config.cookies)
        proxy = self.config.proxy
        if not proxy and getattr(self.config, "proxy_pool", ""):
            from lowhunt.proxypool import from_config

            pool = from_config(self.config.proxy_pool,
                               getattr(self.config, "proxy_cooldown", 300.0))
            if pool is not None:
                proxy = pool.pick()
                if proxy:
                    LOG.info("proxy selected from pool: %s (%d usable)",
                             proxy, pool.healthy())
        if getattr(self.config, "http2", False):
            # Only promise HTTP/2 when the client can deliver it; httpx silently
            # falls back to 1.1 otherwise, which would make the report lie.
            try:
                import h2  # noqa: F401

                kwargs["http2"] = True
            except ImportError:
                LOG.info("http2 requested but the h2 package is missing; using HTTP/1.1")
        if proxy:
            kwargs["proxy"] = proxy
        return kwargs

    async def start(self) -> None:
        if self._client is not None:
            return
        self._client = httpx.AsyncClient(**self._client_kwargs(with_cookies=True))

    async def _anonymous_client(self) -> httpx.AsyncClient:
        """Cookie-less client used to compare authenticated vs public responses."""
        if self._anon_client is None:
            self._anon_client = httpx.AsyncClient(**self._client_kwargs(with_cookies=False))
        # The login POST also travels through this client, so it collects the
        # session cookie. Clear it or every "anonymous" probe is authenticated.
        self._anon_client.cookies.clear()
        return self._anon_client

    def adopt_cookies(self, snapshot) -> None:
        """Copy the session cookies from a login response into the main jar."""
        if self._client is None:
            return
        try:
            from lowhunt.checks.cookies import iter_cookies
        except Exception:  # pragma: no cover - circular import guard
            return
        for cookie in iter_cookies(snapshot):
            self._client.cookies.set(cookie.name, cookie.value)

    @contextlib.asynccontextmanager
    async def burst(self, width: int):
        """Reserve width in-flight slots so the caller requests really overlap.

        A check that needs concurrency - a race, a credential spray - competes for
        the same semaphore as every other check, so its requests arrive one at a
        time and the window it is testing never opens. Reserving the slots up front
        makes the burst atomic with respect to the rest of the scan: either the whole
        burst runs together or it waits.

        The width is clamped to the configured concurrency; budget and rate limits
        still apply to every request inside it.
        """
        width = max(1, min(int(width), int(self.config.concurrency)))
        held = 0
        try:
            for _ in range(width):
                await self._sem.acquire()
                held += 1
            token = self._burst.set(width)
            try:
                yield width
            finally:
                self._burst.reset(token)
        finally:
            for _ in range(held):
                self._sem.release()

    def apply_session(self, *, cookies=None, headers=None) -> None:
        """Install a credential that came from the operator, not from a login POST.

        Applied to the config (so a client built later still carries it) and to the
        live client (so an already-started scan is not left logged out).
        """
        if cookies:
            for name, value in cookies.items():
                self.config.cookies[str(name)] = str(value)
        if headers:
            for name, value in headers.items():
                self.config.extra_headers[str(name)] = str(value)
        client = self._client
        if client is None:
            return
        if cookies:
            for name, value in cookies.items():
                client.cookies.set(name, value)
        if headers:
            client.headers.update({str(k): str(v) for k, v in headers.items()})

    async def aclose(self) -> None:
        for attribute in ("_client", "_anon_client"):
            client = getattr(self, attribute, None)
            if client is None:
                continue
            try:
                await client.aclose()
            except Exception:  # noqa: S110 - a failed close must not break teardown
                pass
            setattr(self, attribute, None)

    # -- locks ------------------------------------------------------------- #

    def _guard_lock(self) -> asyncio.Lock:
        if self._guard is None:
            self._guard = asyncio.Lock()
        return self._guard

    def _budget_guard(self) -> asyncio.Lock:
        if self._budget_lock is None:
            self._budget_lock = asyncio.Lock()
        return self._budget_lock

    # -- budget ------------------------------------------------------------ #

    @property
    def budget_left(self) -> int:
        if self._ledger is not None:
            return self._ledger.left
        return self._budget_left

    @property
    def unreachable(self) -> bool:
        """Several connections refused in a row and nothing ever answered.

        A dead host must not burn the whole budget: every request would wait out
        its own connect timeout first, so a single typo in a URL turns into
        minutes of nothing and a 200-host batch crawls to a halt. Once this is
        true, further requests return None without opening a socket.
        """
        return self.stats.requests == 0 and self._connect_failures >= 3

    async def _spend_budget(self, n: int = 1) -> bool:
        if self._ledger is not None:
            return await self._ledger.spend(n)
        async with self._budget_guard():
            # A reserve is budget the page lane may not touch: the target-lane
            # checks run after the pages, and with 4k catalogue probes a full scan
            # used to spend the whole allowance before LH-FIL-001 ever started.
            if self._budget_left - self._reserved <= 0:
                return False
            self._budget_left -= n
            return True

    def reserve(self, n: int) -> None:
        """Hold back budget for checks that run after the page lane."""
        self._reserved = max(0, int(n))

    def release(self) -> None:
        """Hand the reserve back once the page lane is done."""
        self._reserved = 0

    # -- cache ------------------------------------------------------------- #

    def _cache_put(self, key: tuple[str, str, str], snapshot: Snapshot) -> None:
        """Insert with byte-bounded LRU eviction. Caller holds the guard."""
        cost = snapshot.size
        if cost > self.config.cache_bytes:
            return                      # a single oversized body is never cached
        existing = self._cache.pop(key, None)
        if existing is not None:
            self._cache_bytes -= existing.size
        self._cache[key] = snapshot
        self._cache_bytes += cost
        while self._cache_bytes > self.config.cache_bytes and self._cache:
            _, evicted = self._cache.popitem(last=False)
            self._cache_bytes -= evicted.size
        if self._disk_cache is not None:
            self._disk_cache.put(key[0], key[1], key[2] or None, snapshot)

    @property
    def cache_bytes(self) -> int:
        return self._cache_bytes

    @property
    def cache_entries(self) -> int:
        return len(self._cache)

    # -- attribution ------------------------------------------------------- #

    def begin_attribution(self) -> tuple[list[int], contextvars.Token]:
        """Start charging sends to the caller; returns (counter, token).

        The counter is a one-element list so the increment inside request() needs
        no further allocation, and the ContextVar keeps it per task: concurrent
        pages each get their own bucket instead of sharing the global total.
        """
        bucket: list[int] = [0]
        return bucket, _ATTRIBUTION.set(bucket)

    def end_attribution(self, token: contextvars.Token) -> None:
        """Stop charging this task (always call it - the token is task-bound)."""
        _ATTRIBUTION.reset(token)

    # -- core request ------------------------------------------------------ #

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
        """Perform one request. Returns ``None`` on failure or budget exhaustion.

        ``follow=False`` is the default because checks care about 3xx responses
        (open redirect, method rewriting). Crawling passes ``follow=True`` and
        gets an accumulated ``history``.
        """
        method = method.upper()
        if self.unreachable:
            return None
        if self._client is None:
            await self.start()
        # An anonymous probe must not inherit the session jar: comparing
        # authenticated and anonymous responses is the whole point of LH-AUT-001.
        client = self._client
        if anonymous:
            client = await self._anonymous_client()

        final_url = url
        if params:
            separator = "&" if "?" in url else "?"
            final_url = f"{url}{separator}{urlencode(params, doseq=True)}"

        if data is None:
            key_body = ""
        elif isinstance(data, str):
            key_body = data
        elif isinstance(data, (bytes, bytearray)):
            # A binary body (an archive, an image) has no JSON form; its digest is
            # enough to tell two requests apart in the cache key.
            key_body = hashlib.sha256(bytes(data)).hexdigest()
        else:
            key_body = json.dumps(data, sort_keys=True)
        # an anonymous response is never interchangeable with a session one
        key = (method, "anon:" + final_url if anonymous else final_url, key_body[:256])
        coalescable = cache and method in ("GET", "HEAD") and not body and not anonymous

        # 1. completed response?
        if coalescable:
            hit = await self._cache_hit(key)
            if hit is not None:
                return hit

        # 2. someone else already flying the same request?
        leader = False
        future: asyncio.Future | None = None
        if coalescable:
            leader, future = await self._begin_flight(key)
            if not leader:
                self.stats.coalesced += 1
                try:
                    return await asyncio.shield(future)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: S110 - leader failed; followers get None
                    return None

        # 3. do the work
        snapshot: Snapshot | None = None
        try:
            if not await self._spend_budget(1):
                LOG.debug("request budget exhausted, skipping %s %s", method, url)
            else:
                snapshot = await self._fetch(
                    method, final_url,
                    headers=headers, data=data, follow=follow,
                    timeout=timeout, cache=coalescable, tags=tags,
                    client=client,
                )
        except asyncio.CancelledError:
            if leader and future is not None and not future.done():
                future.cancel()
            raise
        except Exception as exc:  # pragma: no cover - defensive
            if leader and future is not None and not future.done():
                future.set_exception(exc)
            raise
        finally:
            if leader:
                async with self._guard_lock():
                    self._inflight.pop(key, None)

        # 4. publish to anyone who joined while we were flying
        if leader and future is not None and not future.done():
            future.set_result(snapshot)

        return snapshot


    async def _cache_hit(self, key: tuple[str, str, str]) -> Snapshot | None:
        """A completed response for this key, if one is still resident."""
        async with self._guard_lock():
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
        if hit is not None:
            self.stats.cached += 1
            return hit
        if self._disk_cache is not None:
            # A response served from disk is marked with the disk-cache tag, so a
            # finding can say it was reached without going to the network.
            hit = self._disk_cache.get(key[0], key[1], key[2] or None)
            if hit is not None:
                self.stats.cached += 1
        return hit

    async def _begin_flight(
        self, key: tuple[str, str, str]
    ) -> tuple[bool, asyncio.Future]:
        """Register this request as in flight; return (is_leader, future).

        The leader performs the request and publishes the result; followers await
        the same future, so twenty concurrent probes of /.env cost one request.
        """
        async with self._guard_lock():
            future = self._inflight.get(key)
            if future is None:
                future = asyncio.get_running_loop().create_future()
                future.add_done_callback(_consume_exception)
                self._inflight[key] = future
                return True, future
        return False, future
    async def _fetch(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        data: Mapping[str, Any] | str | None,
        follow: bool,
        timeout: float | None,
        cache: bool,
        tags: Iterable[str],
        client: "httpx.AsyncClient | None" = None,
    ) -> Snapshot | None:
        history: list[str] = []
        current_url = url
        current_method = method
        current_data = data
        hops = 0

        while True:
            snapshot = await self._send_once(
                current_method, current_url,
                headers=headers, data=current_data,
                timeout=timeout, tags=tuple(tags), history=tuple(history),
                client=client,
            )
            if snapshot is None:
                return None
            if not follow or not (300 <= snapshot.status < 400):
                break
            location = snapshot.location
            if not location:
                break
            hops += 1
            if hops > self.config.max_redirects:
                LOG.debug("too many redirects for %s", url)
                break
            nxt = urljoin(current_url, location)
            if not nxt.lower().startswith(("http://", "https://")):
                break
            history.append(current_url)
            if snapshot.status == 303 or (
                snapshot.status in (301, 302) and current_method == "POST"
            ):
                current_method = "GET"
                current_data = None
            current_url = nxt

        if history:
            snapshot.history = tuple(history)
        # A followed response belongs to the *final* URL, not the one asked for.
        # Caching it under the original key made a later no-follow probe of a 302
        # come back as 200 - a silent wrong answer, which is the worst kind.
        if cache and not history and snapshot.error is None and client is self._client:
            async with self._guard_lock():
                self._cache_put((method, url, ""), snapshot)
        return snapshot

    async def _send_once(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        data: Mapping[str, Any] | str | None,
        timeout: float | None,
        tags: tuple[str, ...],
        history: tuple[str, ...],
        client: "httpx.AsyncClient | None" = None,
    ) -> Snapshot | None:
        """Send with retries; the per-attempt work lives in _attempt_once."""
        http = client or self._client
        if http is None:
            return None
        merged = dict(self.config.base_headers)
        if headers:
            merged.update(headers)

        attempts = self.config.retries + 1
        last_error: str | None = None
        retryable = False

        for attempt in range(attempts):
            await self._bucket.acquire()
            try:
                if self._burst.get() > 0:
                    # Inside a burst the permits are already held: acquiring again
                    # would deadlock against the very slots this call reserved.
                    return await self._attempt_once(
                        http, method, url,
                        merged=merged, data=data,
                        timeout=timeout, tags=tags, history=history,
                    )
                async with self._sem:
                    return await self._attempt_once(
                        http, method, url,
                        merged=merged, data=data,
                        timeout=timeout, tags=tags, history=history,
                    )
            except TransportError as exc:
                # The attempt boundary speaks exceptions; the retry boundary is
                # the one place that decides whether another try is worth it.
                last_error = exc.reason
                retryable = exc.retryable

            # Bookkeeping and the backoff sleep happen *outside* the semaphore:
            # a retry waiting out its backoff must not occupy a concurrency slot
            # that a healthy request could otherwise use.
            self.stats.failures += 1
            if retryable and attempt + 1 < attempts:
                self.stats.retries += 1
                backoff = self.config.retry_backoff * (2 ** attempt)
                await asyncio.sleep(backoff + (0.05 * attempt))
                continue
            break

        LOG.debug("request failed (%s %s): %s", method, url, last_error)
        return Snapshot(
            request=RequestRecord(
                method=method, url=url, headers={k: v for k, v in merged.items()},
                body=body_text(data),
            ),
            status=0,
            headers=EMPTY_HEADERS,
            body=b"",
            elapsed_ms=0.0,
            error=last_error or "unknown error",
            tags=tags,
            history=history,
        )

    async def _attempt_once(
        self,
        http: "httpx.AsyncClient",
        method: str,
        url: str,
        *,
        merged: Mapping[str, str],
        data: Mapping[str, Any] | str | None,
        timeout: float | None,
        tags: tuple[str, ...],
        history: tuple[str, ...],
    ) -> Snapshot:
        """One attempt; returns the snapshot or raises TransportError.

        A refused connection is not transient - the host is down, the port is
        closed, or DNS lies - so the error says retryable=False. Everything
        else that is not a response is worth one more try.
        """
        started = time.perf_counter()
        try:
            req_headers = dict(merged)
            if isinstance(data, str) and "Content-Type" not in req_headers:
                req_headers["Content-Type"] = "application/x-www-form-urlencoded"
            if isinstance(data, Mapping):
                req_headers.setdefault(
                    "Content-Type", "application/x-www-form-urlencoded"
                )
            async with http.stream(
                method,
                url,
                headers=req_headers,
                content=data if isinstance(data, str) else None,
                data=data if isinstance(data, Mapping) else None,
                timeout=timeout or self.config.timeout,
                follow_redirects=False,
            ) as resp:
                raw_body, truncated = await self._read_body(resp)
                status = resp.status_code
                # A response shorter than its declared Content-Length (when the
                # bytes are the declared ones, not a decoded encoding) means the
                # connection was cut mid-body. An empty 200 that "succeeds" is
                # worse than an error: every JSON-reading rule silently misses.
                # Surface it as retryable so the loop above sends it again.
                declared = resp.headers.get("Content-Length")
                encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
                if (declared and declared.isdigit()
                        and not truncated
                        and int(declared) > len(raw_body)
                        and method != "HEAD"
                        and status not in (204, 304)
                        and encoding in ("", "identity")):
                    raise TransportError(
                        method, url,
                        f"response body cut mid-read: {len(raw_body)}/{declared} bytes",
                        retryable=True,
                    )
                elapsed = (time.perf_counter() - started) * 1000.0
                snapshot = Snapshot(
                    request=RequestRecord(
                        method=method,
                        url=str(resp.request.url),
                        headers=req_headers,
                        body=body_text(data),
                    ),
                    status=status,
                    headers=Headers.from_httpx(resp.headers),
                    body=raw_body,
                    elapsed_ms=round(elapsed, 1),
                    http_version=_http_version(resp),
                    history=history,
                    truncated=truncated,
                    tags=tags,
                )
            self.stats.requests += 1
            self._sample_rate()
            bucket = _ATTRIBUTION.get()
            if bucket is not None:
                bucket[0] += 1
            self._connect_failures = 0
            self._ok_responses += 1
            self._observe_status(status)
            self._remember(snapshot)
            return snapshot
        except httpx.InvalidURL:
            # httpx rejects a query value of the form scheme:value before sending
            # anything; fall back to a verbatim request line.
            if "://" in url:
                return await self._raw_attempt(method, url, req_headers, timeout,
                                               history, tags)
            raise TransportError(method, url, "InvalidURL: no scheme to send",
                                 retryable=False) from None
        except httpx.ConnectError as exc:
            self._connect_failures += 1
            # Three consecutive refusals with nothing ever answered means the
            # host is not there. Tripping this only while zero responses have
            # been seen keeps a busy-but-alive server from being declared dead -
            # which used to stop the crawl and report "0 pages, no findings" as
            # if the site were clean.
            if self._connect_failures >= 3 and self._ok_responses == 0:
                self.unreachable = True
            raise TransportError(method, url, f"{type(exc).__name__}: {exc}",
                                 retryable=False) from None
        except (httpx.TimeoutException, httpx.ReadError,
                httpx.RemoteProtocolError, httpx.TooManyRedirects) as exc:
            raise TransportError(method, url, f"{type(exc).__name__}: {exc}",
                                 retryable=True) from None
        except httpx.HTTPError as exc:
            raise TransportError(method, url, f"{type(exc).__name__}: {exc}",
                                 retryable=True) from None
        except asyncio.CancelledError:  # pragma: no cover
            raise
        except Exception as exc:  # pragma: no cover - defensive
            raise TransportError(method, url, f"{type(exc).__name__}: {exc}",
                                 retryable=True) from None

    async def _raw_attempt(
        self, method: str, url: str, headers: Mapping[str, str],
        timeout: float | None, history: tuple[str, ...], tags: tuple[str, ...],
    ) -> Snapshot:
        """Send a URL httpx refuses to parse, using http.client instead.

        A query value shaped like ``scheme:value`` (``?next=javascript:alert(1)``)
        makes httpx raise InvalidURL before anything leaves the process, which
        silently disabled the whole non-http redirect family of rules. The raw
        path bypasses that parsing: the request line is written verbatim.
        """
        import http.client
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query

        def send() -> tuple[int, list[tuple[str, str]], bytes, str]:
            connection = (
                http.client.HTTPSConnection(parts.hostname, parts.port,
                                            timeout=timeout or self.config.timeout,
                                            context=None)
                if parts.scheme == "https"
                else http.client.HTTPConnection(parts.hostname, parts.port,
                                                timeout=timeout or self.config.timeout)
            )
            try:
                connection.putrequest(method, target)
                for name, value in headers.items():
                    connection.putheader(name, value)
                connection.endheaders()
                response = connection.getresponse()
                body = response.read()
                return response.status, list(response.getheaders()), body, \
                    response.version == 11 and "HTTP/1.1" or "HTTP/1.0"
            finally:
                connection.close()

        started = time.perf_counter()
        try:
            status, pairs, body, version = await asyncio.to_thread(send)
        except OSError as exc:
            raise TransportError(method, url, f"{type(exc).__name__}: {exc}",
                                 retryable=False) from None
        elapsed = (time.perf_counter() - started) * 1000.0
        snapshot = Snapshot(
            request=RequestRecord(method=method, url=url, headers=dict(headers), body=""),
            status=status,
            headers=Headers(pairs),
            body=body,
            elapsed_ms=round(elapsed, 1),
            http_version=version,
            history=history,
            tags=tags,
        )
        self.stats.requests += 1
        self._sample_rate()
        self._ok_responses += 1
        self._observe_status(status)
        self._remember(snapshot)
        return snapshot

    # -- adaptive rate ----------------------------------------------------- #

    def _observe_status(self, status: int) -> None:
        if status in _BACKPRESSURE:
            self._bucket.penalise()
            self.stats.backpressure += 1
            self._ok_streak = 0
            return
        self._ok_streak += 1
        if self._ok_streak and self._ok_streak % self.config.recover_after == 0:
            self._bucket.reward()

    async def _read_body(self, resp: httpx.Response) -> tuple[bytes, bool]:
        """Read at most ``max_body_bytes`` of *decoded* body.

        ``aiter_bytes`` already applies ``Content-Encoding``, so the limit is
        enforced on what actually lands in memory - which is the whole point.
        """
        limit = self.config.max_body_bytes
        buf = bytearray()
        truncated = False
        try:
            async for chunk in resp.aiter_bytes():
                buf.extend(chunk)
                if len(buf) >= limit:
                    del buf[limit:]
                    truncated = True
                    break
        except Exception:  # noqa: S110 - keep whatever arrived before the reset
            pass
        return bytes(buf), truncated

    def _remember(self, snapshot: Snapshot) -> None:
        self._recent.append(snapshot)
        if self.config.har_path and len(self._har) < 20000:
            self._har.append(snapshot)
        if len(self._recent) > self._recent_cap:
            del self._recent[: len(self._recent) - self._recent_cap]

    # -- convenience ------------------------------------------------------- #

    @property
    def unreachable(self) -> bool:
        """True once connection-level failures make further probes pointless."""
        return bool(getattr(self, "_unreachable", False))

    @unreachable.setter
    def unreachable(self, value: bool) -> None:
        self._unreachable = bool(value)

    # -- rate curve -------------------------------------------------------- #

    def _sample_rate(self) -> None:
        """Record (elapsed, requests) about once a second, keeping the list short."""
        now = time.perf_counter() - self._clock
        if now - self._last_sample < 1.0:
            return
        self._last_sample = now
        samples = self.stats.rate_samples
        samples.append([round(now, 2), self.stats.requests])
        if len(samples) > 240:
            # Drop every other sample: the curve keeps its shape and its bounds.
            del samples[::2]

    async def get(self, url: str, **kwargs: Any) -> Snapshot | None:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Snapshot | None:
        kwargs.setdefault("cache", False)
        return await self.request("HEAD", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Snapshot | None:
        kwargs.setdefault("cache", False)
        return await self.request("POST", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Snapshot | None:
        kwargs.setdefault("cache", False)
        return await self.request("OPTIONS", url, **kwargs)

    # -- introspection ----------------------------------------------------- #

    def har_exchanges(self) -> list[Snapshot]:
        return list(self._har)

    def recent_exchanges(self, n: int = 20) -> list[Snapshot]:
        return self._recent[-n:]

    def summary(self) -> dict[str, Any]:
        return {
            "requests": self.stats.requests,
            "cached": self.stats.cached,
            "coalesced": self.stats.coalesced,
            "failures": self.stats.failures,
            "retries": self.stats.retries,
            "budget_left": self._budget_left,
            "cache_entries": len(self._cache),
            "cache_bytes": self._cache_bytes,
            "rate": round(self._bucket.rate, 2),
            "rate_penalties": self._bucket.penalties,
        }


def _http_version(response: httpx.Response) -> str:
    """Normalise the protocol version to 'HTTP/x.y'.

    httpx returns ``"HTTP/1.1"`` on some transports and ``"1.1"`` on others,
    so the prefix is added only when it is missing. Getting this wrong produces
    the embarrassing evidence line ``HTTP/HTTP/1.1 200 OK``.
    """
    raw = (response.http_version or "").strip()
    if not raw:
        return "HTTP/1.1"
    return raw if raw.upper().startswith("HTTP/") else f"HTTP/{raw}"


def _consume_exception(future: asyncio.Future) -> None:
    """Prevents 'Future exception was never retrieved' when nobody joined."""
    if future.cancelled():
        return
    try:
        future.exception()
    except Exception:  # noqa: S110 - consuming the exception is the whole point
        pass


def body_text(data: Mapping[str, Any] | str | None) -> str | None:
    if data is None:
        return None
    if isinstance(data, str):
        return data
    return urlencode(data, doseq=True)


__all__ = [
    "EMPTY_HEADERS",
    "Headers",
    "RequestRecord",
    "Snapshot",
    "TokenBucket",
    "Transport",
    "body_text",
]
