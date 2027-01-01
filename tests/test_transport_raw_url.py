"""A URL httpx refuses to parse still has to be sent.

httpx raises InvalidURL for a query value shaped like scheme:value before the
request leaves the process, which silently disabled every non-http redirect
rule. The transport now writes that request line verbatim with http.client.
"""

from __future__ import annotations

import http.server
import threading

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope
from lowhunt.transport import Transport


class _Redirector(http.server.BaseHTTPRequestHandler):
    """302s to whatever the caller asked for - the open-redirect shape."""

    def do_GET(self) -> None:  # noqa: N802 - http.server contract
        target = self.path.split('to=', 1)[1] if 'to=' in self.path else '/'
        if target.lower().startswith(('data:', 'javascript:')):
            self.send_response(302)
            self.send_header('Location', target)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        body = b'<html><body>ok</body></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


def _serve():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Redirector)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _fetch(payload: str):
    server = _serve()
    port = server.server_address[1]
    try:
        target = Target.parse('http://127.0.0.1:%d/' % port)
        config = ScanConfig(targets=[target.url], rate=0)

        async def go():
            async with Transport(config, Scope.from_target(target)) as transport:
                return await transport.get(
                    'http://127.0.0.1:%d/jump?to=%s' % (port, payload), cache=False)

        return run(go())
    finally:
        server.shutdown()
        server.server_close()


def test_scheme_payload_is_actually_sent():
    snapshot = _fetch('data:text/html,x')
    assert snapshot.status == 302, snapshot.error
    assert snapshot.header('location') == 'data:text/html,x'


def test_javascript_payload_is_actually_sent():
    snapshot = _fetch('javascript:alert(1)')
    assert snapshot.status == 302, snapshot.error
    assert snapshot.header('location').startswith('javascript:')