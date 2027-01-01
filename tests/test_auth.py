"""Authentication replay and the anonymous-access comparison.

Two things are proven here, and they are different:

* the login really adopts a session cookie (a fake transport that ignores
  Set-Cookie would make every downstream finding meaningless);
* the anonymous comparison reports a page only when the anonymous response is a
  real 200 with the same body - a redirect to /login or a 401 must stay silent.
"""

from __future__ import annotations

import pathlib
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

from conftest import run

from lowhunt import auth as auth_module
from lowhunt.checks.authentication import AnonymousAccessCheck
from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.models import Target
from lowhunt.registry import select

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))

from injection_site import Handler as InjectionHandler  # noqa: E402


@pytest.fixture(scope="module")
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), InjectionHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    yield "http://127.0.0.1:" + str(port)
    server.shutdown()
    server.server_close()


def config_for(site: str, paths: list[str]) -> ScanConfig:
    return ScanConfig(
        targets=[site],
        rate=0,
        concurrency=3,
        max_pages=3,
        max_depth=1,
        min_severity="info",
        formats=[],
        auth={
            "login_url": site + "/login",
            "username": "user",
            "password": "secret",
            "protected_paths": paths,
        },
    )


def test_login_adopts_the_session_cookie(site):
    cfg = config_for(site, [])
    engine = ScanEngine(cfg, checks=select(cfg))
    result = run(engine.scan(site))
    assert result.auth.get("ok") is True, result.auth
    assert "session" in result.auth.get("cookies", [])
    assert result.auth.get("status") == 302


def test_anonymous_copy_of_a_protected_page_is_high(site):
    cfg = config_for(site, ["/admin-lite", "/account"])
    engine = ScanEngine(cfg, checks=select(cfg))
    result = run(engine.scan(site))
    auth_findings = [f for f in result.findings if f.check_id == "LH-AUT-001"]
    urls = {f.url for f in auth_findings}
    assert any("/admin-lite" in url for url in urls), "misconfigured page missed"
    assert not any(url.endswith("/account") for url in urls), "properly protected page reported"
    assert all(f.severity.name == "HIGH" for f in auth_findings)


def test_without_auth_block_the_check_is_silent(site):
    cfg = ScanConfig(targets=[site], rate=0, max_pages=2, max_depth=1, formats=[])
    target = Target.parse(site)
    from lowhunt.checks.base import CheckContext
    from lowhunt.scope import Scope
    from lowhunt.transport import Transport

    async def body():
        transport = Transport(cfg, target.host)
        await transport.start()
        try:
            ctx = CheckContext(cfg, transport, target, Scope.from_target(target))
            return await AnonymousAccessCheck().run(ctx, target)
        finally:
            await transport.aclose()

    assert run(body()) == []


def test_settings_require_credentials():
    assert auth_module.settings(ScanConfig()) == {}
    with pytest.raises(Exception):
        auth_module.settings(ScanConfig(auth={"login_url": "/login"}))
    filled = auth_module.settings(ScanConfig(auth={
        "login_url": "/login", "username": "u", "password": "p",
    }))
    assert filled["user_field"] == "username"
