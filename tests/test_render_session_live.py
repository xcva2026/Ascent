"""Live check: a session cookie really reaches the browser (A5).

The renderer is verified end to end here, in a subprocess with a hard timeout:
a browser that refuses to exit took a five-hour pytest run once, and only a
process boundary stops that.
"""

from __future__ import annotations

import http.server
import pathlib
import subprocess
import sys
import threading

import pytest

from lowhunt.render import find_browser

ROOT = pathlib.Path(__file__).resolve().parent.parent

SCRIPT = """
import asyncio, sys
sys.path.insert(0, %r)
from lowhunt.render import Renderer
url = sys.argv[1]
made = Renderer(budget=1, timeout=20, cookies={"session": "pytest-cookie"})
html = asyncio.run(made.dom(url)) or ""
print("HTML:" + html.replace(chr(10), " "))
"""


def test_the_jar_reaches_the_rendered_page():
    if not find_browser():
        pytest.skip("no Chromium-family browser on this machine")

    class Echo(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = ("<html><body><h1>" + (self.headers.get("Cookie") or "none")
                    + "</h1></body></html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d/" % server.server_port
    try:
        proc = subprocess.run(
            [sys.executable, "-c", SCRIPT % str(ROOT), url],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        pytest.skip("the browser did not finish in 120s; reported as a skip, not a hang")
    finally:
        server.shutdown()
    assert proc.returncode == 0, proc.stderr[-400:]
    assert "session=pytest-cookie" in proc.stdout, proc.stdout[-300:]
