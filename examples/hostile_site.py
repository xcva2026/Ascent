"""A deliberately *hostile* site: not vulnerable, just badly behaved.

The other fixture (`vulnerable_site.py`) contains planted bugs. This one contains
the things real servers do that break naive scanners:

* a catch-all page that answers **200 with random content** for every unknown
  path - the case that defeats length-based soft-404 baselines;
* gzip, chunked and oversized bodies;
* a 429 that fires every few requests, to exercise rate backpressure;
* redirect chains, including one that loops;
* malformed HTML, GBK-encoded text, a missing charset;
* a rotating CSP nonce (must NOT be reported as a missing/weak policy);
* three `Set-Cookie` headers on one response;
* a HEAD handler that lies about `Content-Length`.

The success criterion is not "finds N bugs" - it is **zero crashes, zero
check errors, and no false positives from the decorations above**.

    python examples/hostile_site.py --port 8910
    python -m lowhunt scan -u http://127.0.0.1:8910 --max-pages 20 -v
"""

from __future__ import annotations

import argparse
import gzip
import random
import string
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

BIG_BODY = b"x" * (6 * 1024 * 1024)          # larger than max_body_bytes default
SLOW_SECONDS = 4.0


def _noise(length: int = 24) -> str:
    return "".join(random.choices(string.ascii_letters + string.digits, k=length))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "HostileSrv/2.1"
    sys_version = ""

    _hits = 0
    _lock = threading.Lock()

    def log_message(self, *args):  # quiet
        pass

    # -- helpers ----------------------------------------------------------- #

    def _send(
        self,
        status: int,
        body: bytes,
        ctype: str = "text/html; charset=utf-8",
        extra: dict[str, str] | None = None,
        *,
        gzipped: bool = False,
    ) -> None:
        payload = gzip.compress(body) if gzipped else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        if gzipped:
            self.send_header("Content-Encoding", "gzip")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _catch_all(self) -> None:
        """200 + random body for anything unknown: the hard soft-404 case."""
        body = (
            "<!doctype html><html><body>"
            f"<h1>Nothing here</h1><p>ref={_noise(32)}</p>"
            f"<p>ts={int(time.time() * 1000)}</p>"
            "</body></html>"
        ).encode()
        self._send(200, body)

    # -- routing ----------------------------------------------------------- #

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path

        with self._lock:
            Handler._hits += 1
            hit = Handler._hits

        # rate limit: every 4th odd hit is a 429 with Retry-After
        if path == "/limited" and hit % 4 == 0:
            self.send_response(429)
            self.send_header("Retry-After", "1")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/":
            self._send(200, INDEX.encode(), extra={
                "Content-Security-Policy": (
                    f"default-src 'self'; script-src 'nonce-{_noise(16)}'; "
                    "object-src 'none'; frame-ancestors 'self'"
                ),
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=(), microphone=()",
                "Cross-Origin-Opener-Policy": "same-origin",
                "Cross-Origin-Resource-Policy": "same-origin",
                "Cross-Origin-Embedder-Policy": "require-corp",
                "X-Permitted-Cross-Domain-Policies": "none",
            })
            return

        if path == "/gzip":
            self._send(200, PAGE_GZIP.encode(), gzipped=True)
            return

        if path == "/big":
            self._send(200, BIG_BODY, "application/octet-stream")
            return

        if path == "/slow":
            time.sleep(SLOW_SECONDS)
            self._send(200, b"<html><body>finally</body></html>")
            return

        if path == "/chain":
            self._send(302, b"", extra={"Location": "/chain2"})
            return
        if path == "/chain2":
            self._send(302, b"", extra={"Location": "/chain3"})
            return
        if path == "/chain3":
            self._send(200, b"<html><body>end of chain</body></html>")
            return
        if path == "/loop":
            self._send(302, b"", extra={"Location": "/loop"})
            return

        if path == "/malformed":
            self._send(200, MALFORMED.encode())
            return

        if path == "/gbk":
            body = "<html><body>中文页面，编码声明缺失</body></html>".encode("gbk")
            self._send(200, body, "text/html")
            return

        if path == "/cookies":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            body = b"<html><body>cookies</body></html>"
            self.send_header("Content-Length", str(len(body)))
            for cookie in (
                "sid=abc123; Path=/; Domain=localhost",
                "theme=dark; Max-Age=99999999",
                "tracker=t; SameSite=None",
            ):
                self.send_header("Set-Cookie", cookie)
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/longheader":
            self._send(200, b"<html><body>long</body></html>", extra={
                "X-Huge": "y" * 4000,
                "X-Powered-By": "PHP/" + _noise(6),
            })
            return

        if path == "/graphql":
            self._send(200, b'{"data":{"__type":{"name":"Query"}}}', "application/json")
            return
        if path == "/jsonp":
            self._send(200, b"lhprobe({\"ok\":true})", "application/javascript")
            return
        if path == "/.well-known/security.txt":
            # RFC 9116 file that is both Contact-less and expired
            self._send(200, b"User-agent: *\nExpires: 2020-01-01T00:00:00Z\n", "text/plain")
            return
        if path == "/openapi.json":
            self._send(200, b'{"paths":{"/internal/debug":{}}}', "application/json")
            return
        if path in ("/page1", "/page2", "/page3"):
            self._send(200, f"<html><body>{path}</body></html>".encode())
            return

        # ---- API and disclosure surface ---------------------------------- #
        # None of these are "vulnerabilities" in the injectable sense: they are
        # the shapes a real site leaks without ever executing anything.
        if path == "/jsonp":
            callback = (parse_qs(urlsplit(self.path).query).get("callback") or ["cb"])[0]
            self._send(
                200,
                (callback + '({"items":[1,2,3]})').encode(),
                "application/javascript",
            )
            return

        if path == "/graphql":
            # introspection is off, __type still answers
            self._send(
                200,
                b'{"data":{"__type":{"name":"Query","kind":"OBJECT"}}}',
                "application/json",
            )
            return

        if path == "/openapi.json":
            self._send(
                200,
                b'{"openapi":"3.0.1","paths":{"/internal/debug":{"get":{}},'
                b'"/orders":{"get":{}}}}',
                "application/json",
            )
            return

        if path == "/.well-known/security.txt":
            self._send(
                200,
                b"# no contact on purpose\nPolicy: https://example.test/policy\n",
                "text/plain",
            )
            return

        self._catch_all()

    def do_HEAD(self) -> None:  # noqa: N802
        # lies about the length on purpose
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", "999999")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        self._send(200, b"<html><body>ok</body></html>")


INDEX = """<!doctype html>
<html><head><title>Hostile fixture</title></head>
<body>
<h1>Hostile fixture</h1>
<a href="/gzip">gzip</a>
<a href="/big">big</a>
<a href="/slow">slow</a>
<a href="/chain">chain</a>
<a href="/loop">loop</a>
<a href="/malformed">malformed</a>
<a href="/gbk">gbk</a>
<a href="/cookies">cookies</a>
<a href="/longheader">longheader</a>
<a href="/limited">limited</a>
<a href="/page1">page1</a>
<a href="/page2">page2</a>
<a href="/page3">page3</a>
<a href="/search?q=hello">search</a>
<a href="/graphql">graphql</a>
<a href="/jsonp?callback=x">jsonp</a>
<a href="/.well-known/security.txt">security.txt</a>
<a href="/openapi.json">openapi</a>
</body></html>
"""

PAGE_GZIP = """<!doctype html><html><body>
<h1>Compressed</h1><p>This body arrived with Content-Encoding: gzip.</p>
</body></html>
"""

MALFORMED = """<html><body>
<div><span><a href=/broken>unclosed
<p>misnested <b>bold <i>italic</b> still italic</i>
<table><tr><td>cell
</body>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8910)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"hostile fixture on http://{args.host}:{args.port}")
    print("known traps: 200-catch-all, gzip, 6MiB body, 4s delay, redirect loop,")
    print("             429 every 4th request to /limited, GBK, malformed HTML")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
