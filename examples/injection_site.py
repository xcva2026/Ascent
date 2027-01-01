"""A deliberately injectable site, for verifying HIGH severity checks.

Every endpoint below is a classic vulnerable pattern reduced to its smallest
honest form: the parameter reaches a parser, and the parser's reaction is
visible in the response. Nothing here can hurt anyone - it binds to loopback and
only reads its own fake data.

    python examples/injection_site.py --port 8940
    python -m lowhunt scan -u http://127.0.0.1:8940 --max-pages 12 --lang zh

Expected HIGH findings:

    LH-SQL-001  /product?id=1        quote -> sqlite error, tautology differs
    LH-LFI-001  /download?file=...   traversal -> /etc/passwd lookalike
    LH-SST-001  /hello?name=...      {{7*7}} -> 49
    LH-SRF-001  /fetch?url=...       loopback callback + file:// read
    LH-GIT-001  /.git/HEAD+config    repository exposed
    LH-DMP-001  /backup.sql          dump downloadable
    LH-CRL-001  /go?next=...         CRLF split through the Location header
"""

from __future__ import annotations

import argparse
import json
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

INDEX = """<!doctype html><html><head><title>Injectable fixture</title></head>
<body>
<h1>Shop</h1>
<a href="/product?id=1">product</a>
<a href="/download?file=report.pdf">report</a>
<a href="/hello?name=world">greeting</a>
<a href="/fetch?url=/assets/logo.png">fetch</a>
<a href="/go?next=/home">redirect</a>
<script>
  // a live-looking key pasted into the bundle, plus an API call worth inventory
  const AWS_KEY = "AKIA7QZ2X4M9K3L8P5RT";
  fetch("/api/v1/products?page=2").then(function (r) { return r.json(); });
</script>
</body></html>
"""

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
)

DUMP = """-- MySQL dump 10.13  Distrib 8.0.34, for Linux (x86_64)
--
-- Host: localhost    Database: shop
-- ------------------------------------------------------
DROP TABLE IF EXISTS users;
CREATE TABLE users (
  id int NOT NULL AUTO_INCREMENT,
  email varchar(120) NOT NULL,
  password_hash varchar(255) NOT NULL,
  PRIMARY KEY (id)
);
INSERT INTO users VALUES (1,'admin@example.test','$2b$12$deadbeefdeadbeefdeadbe');
INSERT INTO users VALUES (2,'user@example.test','$2b$12$cafebabecafebabecafeba');
"""


#: Identical for every visitor - that is the whole point of /admin-lite.
ACCOUNT_PAGE = """<html><body>
<h1>Your account</h1>
<p>Signed in as scanner@example.test.</p>
<ul>
  <li>Order 1041 &mdash; shipped</li>
  <li>Order 1042 &mdash; processing</li>
  <li>Order 1043 &mdash; refunded</li>
</ul>
<p>Billing address on file: 1 Example Street, Testville, TE1 1AA.</p>
<p>Support tier: standard. Invoices are available for the last 12 months.</p>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "InjectableSrv/1.0"

    def log_message(self, *args):
        pass

    # -- plumbing ---------------------------------------------------------- #
    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8",
              extra: dict[str, str] | None = None) -> None:
        payload = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    # -- routes ------------------------------------------------------------ #
    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query, keep_blank_values=True)

        if path == "/":
            self._send(200, INDEX)
            return
        if path == "/product":
            self._product(query.get("id", [""])[0])
            return
        if path == "/download":
            name = query.get("file", [""])[0]
            if ".." in unquote(name) or name.startswith("/etc/"):
                self._send(200, PASSWD, "text/plain; charset=utf-8")
            else:
                self._send(200, "PDF-1.4 fake report", "application/pdf")
            return
        if path == "/hello":
            self._send(200, "<html><body><h1>Hello "
                       + _render(query.get("name", ["world"])[0])
                       + "</h1></body></html>")
            return
        if path == "/fetch":
            self._send(200, _fetch(query.get("url", [""])[0]), "text/plain; charset=utf-8")
            return
        if path == "/go":
            self._redirect(query.get("next", ["/home"])[0])
            return
        if path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
            return
        if path == "/.git/config":
            self._send(200, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
                            "[remote \"origin\"]\n\turl = git@example.test:shop.git\n",
                       "text/plain")
            return
        if path == "/admin-lite":
            # the bug: the same page is served with no session at all
            self._send(200, "<html><body><h1>Your account</h1>"
                            "<p>balance: 42 credits; email: user@example.test</p></body></html>")
            return
        if path == "/login":
            self._send(200, "<html><body><form method=post action=/login>"
                            "<input name=username><input name=password type=password>"
                            "</form></body></html>")
            return
        if path == "/server-status":
            self._send(200, "<html><body><h1>Apache Server Status for 127.0.0.1</h1>"
                            "<dl><dt>Server Version: Apache/2.4.58</dt></dl></body></html>")
            return
        if path == "/actuator/env":
            self._send(200, json.dumps({
                "activeProfiles": ["prod"],
                "propertySources": [{"name": "applicationConfig",
                                     "properties": {"spring.datasource.password": "s3cr3t"}}],
            }), "application/json")
            return
        if path.startswith("/orders/"):
            # The bug is the missing ownership check: any session reads the same
            # record, so two identities get byte-identical responses.
            if "session=" in (self.headers.get("Cookie") or ""):
                self._send(200, '{"order": 7, "owner": "alice", "items": ["widget"]}',
                           "application/json; charset=utf-8")
            else:
                self._send(401, '{"error": "login required"}',
                           "application/json; charset=utf-8")
            return
        if path == "/backup.sql":
            self._send(200, DUMP, "text/plain; charset=utf-8")
            return
        if path == "/grafana/login":
            # A catalogue row with no auth wall at all: the same body is served
            # to everyone. LH-EXP-004 can only be raised to High when a login was
            # configured, because only then is there something to compare with.
            self._send(200, "<html><head><title>Grafana</title></head>"
                            "<body><h1>Grafana</h1><div id=login>sign in</div></body></html>")
            return
        if path == "/account":
            # properly protected: the server refuses the anonymous request
            if "session=" not in (self.headers.get("cookie") or ""):
                self._send(302, "", extra={"Location": "/login"})
                return
            self._send(200, ACCOUNT_PAGE)
            return
        if path == "/admin-lite":
            # the bug being detected: the guard lives in the template, the server
            # happily returns the same 200 body to everyone
            self._send(200, ACCOUNT_PAGE)
            return
        self._send(404, "<html><body>not found</body></html>")

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/login":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            form = parse_qs(raw)
            if (form.get("password") or [""])[0] != "secret":
                self._send(401, "<html><body>bad credentials</body></html>")
                return
            self._send(302, "", extra={
                "Location": "/account",
                "Set-Cookie": "session=ok; Path=/; HttpOnly",
            })
            return
        self._send(404, "not found", "text/plain")

    def _product(self, raw: str) -> None:
        if "'" in raw or chr(34) in raw:
            if "AND '1'='1" in raw:
                self._send(200, "<html><body><h1>Products</h1><p>Widget 1</p></body></html>")
                return
            if "AND '1'='2" in raw:
                self._send(200, "<html><body><h1>No products match</h1></body></html>")
                return
            self._send(500, "<html><body><pre>sqlite3.OperationalError: near \""
                       + raw + "\": syntax error</pre></body></html>")
            return
        self._send(200, "<html><body><h1>Products</h1><p>Widget 1</p></body></html>")

    def _redirect(self, target: str) -> None:
        value = unquote(target)
        if "\r" in value or "\n" in value:
            # emulate a stack that concatenates the parameter into a header: every
            # line becomes its own header
            payload = b""
            self.send_response(302)
            for line in value.replace("\r", "\n").split("\n"):
                if line.strip():
                    self.send_header("Location" if line == value.split("\n")[0] else line.split(":")[0],
                                     line.split(":", 1)[1].strip() if ":" in line else line)
            self.send_header("Content-Length", "0")
            self.end_headers()
            _ = payload
            return
        self._send(302, "", extra={"Location": value})


def _render(value: str) -> str:
    """The naive template render: exactly the bug being detected."""
    out = value
    for expression, result in (
        ("{{7*7}}", "49"),
        ("{{7*'7'}}", "7777777"),
        (chr(36) + "{7*7}", "49"),
        ("<%= 7*7 %>", "49"),
        ("#{7*7}", "49"),
        ("{{config}}", "SECRET_KEY=dev-secret <Config {'DEBUG': True}>"),
    ):
        out = out.replace(expression, result)
    return out


def _fetch(target: str) -> str:
    if target.startswith("file://"):
        return PASSWD if target.endswith("passwd") else ""
    if target.startswith("http://127.0.0.1") or target.startswith("http://localhost"):
        try:
            with urllib.request.urlopen(target, timeout=3) as response:  # noqa: S310
                return response.read(4096).decode("utf-8", "replace")
        except Exception as exc:  # noqa: S110 - the fixture reports it instead
            return "fetch failed: " + str(exc)
    return "invalid url"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8940)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(f"injectable fixture on http://{args.host}:{args.port}")
    print("expected high: SQLi / LFI / SSTI / SSRF / .git / dump / CRLF")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
