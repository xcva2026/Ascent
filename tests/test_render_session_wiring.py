"""The renderer must inherit the session the transport already holds (A5)."""

from __future__ import annotations

import httpx

from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine


class Client:
    def __init__(self, pairs):
        self.cookies = httpx.Cookies()
        for name, value in pairs:
            self.cookies.set(name, value)


class Transport:
    def __init__(self, pairs):
        self._client = Client(pairs)


def test_config_cookies_are_carried():
    engine = ScanEngine(ScanConfig(targets=["http://x"], cookies={"a": "1"}), checks=[])
    assert engine._session_cookies(Transport([])) == {"a": "1"}


def test_login_adopted_cookies_win_over_the_config():
    engine = ScanEngine(ScanConfig(targets=["http://x"], cookies={"a": "1"}), checks=[])
    jar = engine._session_cookies(Transport([("a", "2"), ("session", "s1")]))
    assert jar == {"a": "2", "session": "s1"}


def test_a_transport_without_a_jar_is_not_fatal():
    engine = ScanEngine(ScanConfig(targets=["http://x"]), checks=[])
    assert engine._session_cookies(object()) == {}
