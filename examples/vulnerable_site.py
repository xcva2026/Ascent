"""A deliberately flawed site, for verifying lowhunt end to end.

    python examples/vulnerable_site.py --port 8899
    python -m lowhunt scan -u http://127.0.0.1:8899 --max-pages 12

Every flaw below is one the scanner is meant to find. Nothing here is remotely
exploitable against anyone but yourself: it binds to loopback by default and
serves fixed strings.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

INDEX = """<!doctype html>
<html>
<head>
  <title>Lowhunt Fixture</title>
  <script src="http://cdn.insecure.example/tracker.js"></script>
  <link rel="stylesheet" href="/static/app.css">
</head>
<body>
  <h1>Fixture site</h1>
  <!-- internal note: staging admin at /admin-old, key rotation pending -->
  <a href="/search?q=hello&next=/home">search</a>
  <a href="/search?q=boom">broken search</a>
  <a href="/redirect?url=/home">redirect</a>
  <a href="/api/data">api</a>
  <a href="/static/">static</a>
  <a href="/page2">page two</a>
  <img src="/img/logo.png" alt="logo">

  <form action="/login" method="post">
    <input name="username" type="text">
    <input name="password" type="password">
    <button type="submit">Sign in</button>
  </form>

  <form action="/legacy-login" method="get">
    <input name="user" type="text">
    <input name="passwd" type="password">
    <button type="submit">Legacy sign in</button>
  </form>

  <script>
    const API_BASE = "/api/v1";
    fetch(API_BASE + "/profile");
    // a session token handed to the page in plain JSON
    window.__BOOTSTRAP__ = {
      "access_token": "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    };
  </script>
</body>
</html>
"""

SEARCH = """<!doctype html>
<html><head><title>Search</title></head>
<body><h1>Results for {q}</h1><p>No matches.</p></body></html>
"""

ERROR = """<!doctype html>
<html><head><title>Error</title></head>
<body>
<h1>Application error</h1>
<pre>Traceback (most recent call last):
  File "/srv/app/views.py", line 88, in search
    cursor.execute(query)
sqlite3.OperationalError: no such column: {col}</pre>
<p>Requested from 10.0.4.17</p>
</body></html>
"""

DIRECTORY = """<!doctype html>
<html><head><title>Index of /static</title></head>
<body><h1>Index of /static</h1>
<ul>
<li><a href="app.css">app.css</a></li>
<li><a href="backup.zip">backup.zip</a></li>
<li><a href="notes.txt">notes.txt</a></li>
</ul></body></html>
"""

ROBOTS = """User-agent: *
Disallow: /admin
Disallow: /backup
Disallow: /.git
Disallow: /internal-api
"""

ENV_FILE = "APP_ENV=production\nAPP_KEY=base64:ZmFrZWtleWZha2VrZXk=\nDB_PASSWORD=hunter2\n"
GIT_CONFIG = (
    "[core]\n"
    "\trepositoryformatversion = 0\n"
    "\tfilemode = true\n"
    '[remote "origin"]\n'
    "\turl = git@example.com:secret/app.git\n"
)

OPENAPI_SPEC = json.dumps({
    "openapi": "3.0.1",
    "info": {"title": "Fixture API", "version": "1.4.2"},
    "paths": {
        "/api/v1/users": {"get": {"summary": "List users"}},
        "/api/v1/users/{id}": {"get": {"summary": "Read user"}},
        "/api/v1/internal/debug": {"get": {"summary": "Dump internals"}},
    },
}, indent=2)

PAGES = {
    "/page2": "<!doctype html><html><body><h1>Second page</h1></body></html>",
    "/static/app.css": "body{margin:0}",
    "/api/data": json.dumps({"users": [{"id": 1, "email": "a@example.com"}], "next": "/api/data?p=2"}),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "FixtureSrv/0.9.3"
    sys_version = ""

    def log_message(self, *args):  # quiet
        pass

    # -- plumbing ---------------------------------------------------------- #

    def _send(
        self,
        status: int,
        body: str | bytes,
        content_type: str = "text/html; charset=utf-8",
        extra: dict[str, str] | None = None,
    ) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Powered-By", "PHP/7.4.3")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    # -- routing ----------------------------------------------------------- #

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query)

        # --- the intentionally vulnerable surface ------------------------- #
        if path == "/":
            self._send(200, INDEX, extra={
                "Set-Cookie": "PHPSESSID=abc123def456; Path=/; Domain=127.0.0.1",
                "Access-Control-Allow-Origin": self.headers.get("Origin", "*"),
                "Access-Control-Allow-Credentials": "true",
            })
            return

        if path == "/search":
            term = (query.get("q") or [""])[0]
            if term == "boom":
                self._send(500, ERROR.format(col=term))
            else:
                # reflected verbatim: no encoding at all
                self._send(200, SEARCH.format(q=term))
            return

        if path == "/redirect":
            target = (query.get("url") or ["/home"])[0]
            self._send(302, "", extra={"Location": target})
            return

        if path == "/.env":
            self._send(200, ENV_FILE, "text/plain; charset=utf-8")
            return
        if path == "/.git/config":
            self._send(200, GIT_CONFIG, "text/plain; charset=utf-8")
            return
        if path == "/openapi.json":
            self._send(200, OPENAPI_SPEC, "application/json")
            return
        if path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain; charset=utf-8")
            return
        if path == "/static/":
            self._send(200, DIRECTORY)
            return

        if path in PAGES:
            ctype = "text/css" if path.endswith(".css") else (
                "application/json" if path.endswith("data") else "text/html; charset=utf-8"
            )
            self._send(200, PAGES[path], ctype)
            return

        if path == "/graphql":
            self._send(200, json.dumps({"data": {"__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "types": [{"name": "Query", "kind": "OBJECT"}, {"name": "User", "kind": "OBJECT"}],
            }}}), "application/json")
            return

        self._send(404, "<!doctype html><html><body>Not found</body></html>")
        return

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(200, "", extra={
            "Allow": "GET, HEAD, POST, PUT, DELETE, TRACE, OPTIONS",
            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE",
            "Access-Control-Allow-Headers": "*",
            "Access-Control-Max-Age": "864000",
        })

    def do_PUT(self) -> None:  # noqa: N802
        # Accepts writes to any path, which is exactly the misconfiguration
        # LH-MTD-001 verifies under --aggressive. Nothing is stored: the handler
        # only proves that the verb is routed somewhere.
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self._send(201, "", "text/plain")

    def do_DELETE(self) -> None:  # noqa: N802
        self._send(204, "", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path == "/graphql":
            self._send(200, json.dumps({"data": {"__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "types": [{"name": "Query", "kind": "OBJECT"}],
            }}}), "application/json")
            return
        self._send(200, "<!doctype html><html><body>ok</body></html>")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8899)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"fixture listening on http://{args.host}:{args.port}")
    print("press ctrl-c to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
