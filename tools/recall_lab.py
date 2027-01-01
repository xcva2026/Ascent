"""A labelled recall lab: no Docker, no external target.

Every planted flaw names the check that should fire, so the output is a
recall number with known ground truth rather than an anecdote.

    python tools/recall_lab.py

Measured 2026-12-02 (standard profile): 18/19 planted checks fire. The one
miss is LH-COR-001, and the reason is in the product, not the lab: the CORS
rule probes the site root only (cors.py: `probe_url = subject.root`), while
CORS misconfigurations live on /api/*. Fed an echoing handler in isolation,
the same rule returns four findings.
"""

from __future__ import annotations

import glob
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import time
import urllib.parse
from http.server import ThreadingHTTPServer

EXPECTED = {
    "LH-FIL-001": "/.env",
    "LH-GIT-001": "/.git/config",
    "LH-DMP-001": "/backup.sql",
    "LH-DOC-001": "/swagger/index.html",
    "LH-HDR-003": "/",
    "LH-HDR-005": "/",
    "LH-HDR-006": "/",
    "LH-CKI-002": "/login",
    "LH-CKI-003": "/login",
    "LH-CSR-001": "/profile",
    "LH-FRM-001": "/quick-login",
    "LH-RDR-001": "/go?next=",
    "LH-LFI-001": "/file?name=",
    "LH-SQL-001": "/item?id=",
    "LH-XSS-001": "/q?term=",
    "LH-API-001": "/api/jsonp?callback=",
    "LH-COR-001": "/api/data",
    "LH-INF-010": "/server-status",
    "LH-INF-001": "/boom",
    "LH-CKI-006": "/login",
    "LH-CKI-007": "/login",
    "LH-CAC-005": "/public-cache",
    "LH-COR-004": "/api/open",
    "LH-SEC-001": "/app",
    "LH-RDR-003": "/go?next=javascript:",
    "LH-INF-003": "/boom",
    "LH-INF-004": "/comment",
    "LH-INF-005": "/backup.php",
    "LH-INF-009": "/app.js.map",
    "LH-DOC-002": "/openapi.json",
    "LH-CAC-001": "/statement",
    "LH-RDR-004": "/jump?to=/safe",
    "LH-CRL-001": "/crumb?next=/",
    # true on every response this lab sends (no hardening headers at all)
    "LH-HDR-007": "/",
    "LH-HDR-008": "/",
    "LH-HDR-009": "/",
    "LH-HDR-011": "/",
    "LH-HDR-012": "/",
    "LH-CAC-004": "/login",
    "LH-CAC-002": "/api/data",
    "LH-INF-016": "/.well-known/security.txt",
    # planted on top of the shared defaults
    # LH-CKI-001 is https-only (the rule returns early on plain http), so this
    # http-only lab cannot plant it; see the docstring.
    "LH-CKI-008": "/profile",
    # COR-003 needs an observation the crawler fetched with `Origin: null`;
    # the page lane never sends that header, so it stays an open question.
    "LH-COR-003": "/api/data",
    "LH-INF-014": "/comment",
    "LH-INF-017": "/powered"
}

NL = chr(10)
Q = chr(39)

DUMP = ('-- MySQL dump 10.13' + NL + 'DROP TABLE IF EXISTS users;' + NL
        + 'CREATE TABLE users (id int, name text);' + NL
        + 'INSERT INTO users VALUES (1,' + Q + 'alice' + Q + ',' + Q
        + '$2y$10$abc' + Q + ');' + NL)

ERR = ('<html><body>'
       '<b>Warning</b>: mysqli_connect(): (HY000/1045): Access denied for user'
       ' in <b>/var/www/html/db.php</b> on line <b>12</b><br />'
       '<b>Fatal error</b>: Uncaught PDOException in /var/www/html/item.php:31'
       ' Stack trace: #0 {main} thrown</body></html>')

ENV = 'APP_ENV=production' + NL + 'DB_PASSWORD=hunter2' + NL
ENV += 'AWS_SECRET_ACCESS_KEY=abc123' + NL
GIT = '[core]' + NL + 'repositoryformatversion = 0' + NL + 'bare = false' + NL
SWAGGER = ('<html><body><div id="swagger-ui">Swagger UI</div>'
           '<script src="swagger-ui-bundle.js"></script></body></html>')
LOGIN = ('<html><body><form action="/login" method="post">'
         '<input name="username"><input type="password" name="password">'
         '</form>buddy</body></html>')
QUICK = ('<html><body><form method="get" action="/login">'
         '<input name="username"><input type="password" name="password">'
         '</form></body></html>')
PROFILE = ('<html><body><form action="/profile" method="post">'
           '<input name="nickname"><input type="submit"></form></body></html>')
STATUS = ('<html><body><h1>Apache Server Status for 127.0.0.1</h1><dl>'
          '<dt>Server Version: Apache/2.4.54</dt>'
          '<dt>Total Accesses: 12</dt></dl></body></html>')
PASSWD = ('root:x:0:0:root:/root:/bin/bash' + NL
          + 'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin' + NL)

HOME = ('<html><head><title>lab</title></head><body>'
        '<a href="/login">login</a> <a href="/profile">profile</a> '
        '<a href="/quick-login">quick</a> <a href="/go?next=/home">go</a> '
        '<a href="/q?term=hi">search</a> <a href="/item?id=1">item</a> '
        '<a href="/file?name=readme.txt">file</a> '
        '<a href="/api/data">data</a> '
        '<a href="/api/jsonp?callback=cb">jsonp</a> '
        '<a href="/server-status">status</a> <a href="/boom">boom</a> '
        '<a href="/public-cache">cached</a> <a href="/api/open">open api</a> '
        '<a href="/app">app</a> <a href="/config.js">config</a> '
        '<a href="/comment">comment</a> <a href="/backup.php">src</a> '
        '<a href="/openapi.json">spec</a> <a href="/statement">stmt</a> '
        '<a href="/crumb?next=/safe">crumb</a> <a href="/jump?to=/safe">jump</a> '
        '<a href="/powered">powered</a>'
        '</body></html>')


class H(http.server.BaseHTTPRequestHandler):
    server_version = 'Apache/2.4.54 (Debian)'
    sys_version = ''

    def _send(self, code, body='', headers=(), ctype='text/html; charset=utf-8'):
        raw = body.encode('utf-8') if isinstance(body, str) else body
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path, query = parsed.path, urllib.parse.parse_qs(parsed.query)
        if path == '/.env':
            return self._send(200, ENV)
        if path == '/.git/config':
            return self._send(200, GIT)
        if path == '/backup.sql':
            return self._send(200, DUMP, ctype='text/plain; charset=utf-8')
        if path == '/swagger/index.html':
            return self._send(200, SWAGGER)
        if path == '/login':
            return self._send(200, LOGIN, [
                ('Set-Cookie', 'session=deadbeef; Path=/; Max-Age=99999999'),
                ('Set-Cookie', 'tracker=abc123'),
            ])
        if path == '/profile':
            return self._send(200, PROFILE, [('Set-Cookie', 'csrf_token=abc; Path=/')])
        if path == '/powered':
            return self._send(200, '<html><body>powered</body></html>',
                              [('X-Powered-By', 'PHP/7.4.3')])
        if path == '/quick-login':
            return self._send(200, QUICK)
        if path == '/profile-old':
            return self._send(200, PROFILE)
        if path == '/go':
            return self._send(302, '', [('Location', (query.get('next') or ['/'])[0])])
        if path == '/file':
            name = (query.get('name') or [''])[0]
            return self._send(200, PASSWD if ('..' in name or name[:1] == '/')
                                       else 'readme contents')
        if path == '/item':
            ident = (query.get('id') or ['1'])[0]
            return self._send(200, ERR if (Q in ident or '"' in ident)
                                       else '<html><body>item ' + ident + '</body></html>')
        if path == '/q':
            term = (query.get('term') or [''])[0]
            return self._send(200, '<html><body>results for ' + term + '</body></html>')
        if path == '/api/jsonp':
            cb = (query.get('callback') or ['cb'])[0]
            return self._send(200, cb + '({"ok":true});',
                               ctype='application/javascript')
        if path == '/public-cache':
            return self._send(200, '<html><body>public page</body></html>',
                              [('Cache-Control', 'public, max-age=600'),
                               ('Set-Cookie', 'view=1; Path=/')])
        if path == '/api/open':
            return self._send(200, '{"ok":true}',
                              [('Access-Control-Allow-Origin', '*'),
                               ('Access-Control-Allow-Credentials', 'true')],
                              ctype='application/json')
        if path == '/comment':
            return self._send(200, '<html><body>hi' + chr(10)
                                   + '<!-- TODO: remove dev creds admin/S3cret! -->'
                                   + '<!-- contact: ops@lab.test -->'
                                   + '</body></html>')
        if path == '/backup.php':
            return self._send(200, '<?php' + chr(10)
                                   + '$db = new PDO("mysql:host=localhost;dbname=app",'
                                   + ' "root", "toor");' + chr(10)
                                   + '?>', ctype='text/plain; charset=utf-8')
        if path == '/app.js.map':
            return self._send(200, '{"version":3,"file":"app.js",'
                                   '"sources":["webpack:///src/app.js"],'
                                   '"sourcesContent":["const a = 1;"],'
                                   '"mappings":"AAAA,SAASA"}', ctype='application/json')
        if path == '/openapi.json':
            return self._send(200, '{"openapi":"3.0.0","servers":[{"url":'
                                   '"https://internal.corp.local/api"}],'
                                   '"paths":{"/admin/users":{}}}', ctype='application/json')
        if path == '/statement':
            # CAC-001 is an HTML rule: a PDF is not a document it can read
            return self._send(200, '<html><body><h1>Account statement</h1>'
                                   '<p>Card number 4111 1111 1111 1111</p>'
                                   '<p>Balance 1200.00</p></body></html>',
                              [('Cache-Control', 'public, max-age=86400')])
        if path == '/jump':
            # 200 for ordinary values (so the crawler keeps the page and its param),
            # 302 when the value is a scheme the browser should never follow.
            target = (query.get('to') or ['/safe'])[0]
            if target.lower().startswith(('data:', 'javascript:')):
                return self._send(302, '', [('Location', target)])
            return self._send(200, '<html><body>jumped to ' + target + '</body></html>')
        if path == '/crumb':
            # reflects the parameter into a header: the CRLF sink the rule looks for
            return self._send(200, 'ok', [('X-Redirect-To', (query.get('next') or ['/'])[0])])
        if path == '/app':
            return self._send(200, '<html><body><h1>app</h1>' + chr(10)
                                   + '<script src="/app.js"></script>' + chr(10)
                                   + '<script>var cfg = {awsAccessKeyId: '
                                   + '"AKIAZ7Q3XK2LMN4PQRST"};</script>'
                                   + '</body></html>')
        if path == '/config.js':
            return self._send(200, 'var cfg = {};' + chr(10)
                                   + '//# sourceMappingURL=/app.js.map',
                              ctype='application/javascript')
        if path == '/api/data':
            origin = self.headers.get('Origin') or 'https://evil.test'
            if origin == 'null':
                origin = 'null'   # the null-origin hole COR-003 looks for
            return self._send(200, '{"rows":[1,2,3]}',
                               [('Access-Control-Allow-Origin', origin),
                                ('Access-Control-Allow-Credentials', 'true')],
                               ctype='application/json')
        if path == '/.well-known/security.txt':
            return self._send(200, 'Expires: 2027-01-01T00:00:00Z' + NL
                                   + 'Preferred-Languages: en',
                              ctype='text/plain; charset=utf-8')
        if path == '/server-status':
            return self._send(200, STATUS)
        if path == '/boom':
            return self._send(500, ERR)
        return self._send(200, HOME)

    def log_message(self, *args):
        pass


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_for(port: int, seconds: float = 8.0) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def main() -> int:
    if '--serve' in sys.argv:
        port = int(sys.argv[sys.argv.index('--serve') + 1])
        ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
        return 0

    port = free_port()
    lab = subprocess.Popen([sys.executable, __file__, '--serve', str(port)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = pathlib.Path('reports/recall_lab')
    try:
        if not wait_for(port):
            print('lab did not come up on port %d' % port)
            return 2
        proc = subprocess.run(
            [sys.executable, '-m', 'lowhunt', 'scan',
             '-u', 'http://127.0.0.1:%d' % port,
             '--profile', 'standard', '--max-pages', '25',
             # the 8k catalogue spends the default 6k request budget before
             # the crawl is done, so the lab would starve its own pages.
             '--max-requests', '20000',
             '-o', str(out), '-q'],
            capture_output=True, text=True)
        if proc.returncode != 0:
            print('scan exited %d: %s' % (proc.returncode, (proc.stderr or '')[-300:]))
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=5)
        except subprocess.TimeoutExpired:
            lab.kill()

    reports = sorted(glob.glob(str(out / '*.json')))
    if not reports:
        print('no report produced')
        return 2
    # by mtime, not by name: the file name starts with the port, so sorting by
    # name picks whichever run happened to get the highest port.
    newest = max(reports, key=lambda path: pathlib.Path(path).stat().st_mtime)
    data = json.loads(pathlib.Path(newest).read_text(encoding='utf-8'))
    data = data[0] if isinstance(data, list) else data
    found = {f.get('check') for f in (data.get('findings') or [])}
    hit = [k for k in EXPECTED if k in found]
    missed = sorted(k for k in EXPECTED if k not in found)
    print('pages %d · planted %d · found %d · recall %.0f%%'
          % (data['stats']['pages'], len(EXPECTED), len(hit),
             100.0 * len(hit) / len(EXPECTED)))
    print('missed:', missed)
    print('also fired:', sorted(found - set(EXPECTED)))
    return 0 if not missed else 1


if __name__ == '__main__':
    raise SystemExit(main())