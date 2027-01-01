"""Login replay: the happy path is one branch, real sites fail in all the others.

Everything here uses a fake transport, so nothing touches a network and each failure
mode is reachable in isolation. What matters is that a failed login is *reported as
failed* with a reason: a scan that quietly runs unauthenticated produces a report full
of "not found" and looks healthy.

Async is driven with asyncio.run rather than a pytest plugin: the project has no
pytest-asyncio, and adding a plugin for eight tests would be a dependency the offline
install cannot satisfy.
"""

from __future__ import annotations

import asyncio
import base64
import json
from types import SimpleNamespace

import pytest

from lowhunt import auth
from lowhunt.errors import LoginError
from lowhunt.models import Target
from lowhunt.transport import Headers, RequestRecord, Snapshot

TARGET = Target.parse("http://h/")


class FakeTransport:
    def __init__(self, snapshot=None, raises=None) -> None:
        self.snapshot = snapshot
        self.raises = raises
        self.sent: list[dict] = []
        self.session: dict = {}

    async def request(self, method, url, **kwargs):
        self.sent.append({"method": method, "url": url, **kwargs})
        if self.raises:
            raise self.raises
        return self.snapshot

    def apply_session(self, *, cookies=None, headers=None) -> None:
        if cookies:
            self.session.setdefault("cookies", {}).update(cookies)
        if headers:
            self.session.setdefault("headers", {}).update(headers)

    def adopt_cookies(self, snapshot) -> None:
        self.session["adopted"] = True


def _snapshot(status: int, body: str = "") -> Snapshot:
    headers = Headers([("Content-Type", "text/html; charset=utf-8")])
    record = RequestRecord(method="POST", url="http://h/login")
    return Snapshot(request=record, status=status, headers=headers,
                    body=body.encode("utf-8"))


def _config(**block) -> SimpleNamespace:
    return SimpleNamespace(auth=block)


def _run(transport, config):
    return asyncio.run(auth.login(transport, config, TARGET))


# -- settings: refused before a single packet is sent ---------------------------


def test_an_unknown_mode_is_refused() -> None:
    with pytest.raises(LoginError):
        auth.settings(_config(mode="telepathy", login_url="/login"))


def test_cookie_mode_needs_a_cookie() -> None:
    with pytest.raises(LoginError):
        auth.settings(_config(mode="cookie"))


def test_bearer_mode_needs_a_token() -> None:
    with pytest.raises(LoginError):
        auth.settings(_config(mode="bearer"))


def test_a_bare_relative_login_url_is_refused() -> None:
    with pytest.raises(LoginError):
        auth.settings(_config(login_url="login", username="u", password="p"))


def test_a_missing_password_is_refused() -> None:
    with pytest.raises(LoginError):
        auth.settings(_config(login_url="/login", username="u"))


def test_the_cookie_header_parser_handles_real_shapes() -> None:
    parsed = auth.parse_cookie_header("a=1; b=2")
    assert {key: str(value) for key, value in parsed.items()} == {"a": "1", "b": "2"}
    assert auth.parse_cookie_header("") == {}
    assert set(auth.parse_cookie_header(" novalue ; c=3 ")) == {"c"}


# -- replay: every failure mode stays a failure ---------------------------------


def test_a_missing_snapshot_is_a_failed_login_with_a_reason() -> None:
    result = _run(FakeTransport(snapshot=None),
                  _config(mode="form", login_url="/login", username="u", password="p"))
    assert result.ok is False
    assert result.detail == "login request failed"


def test_a_transport_exception_does_not_escape() -> None:
    result = _run(FakeTransport(raises=RuntimeError("boom")),
                  _config(mode="form", login_url="/login", username="u", password="p"))
    assert result.ok is False
    assert "RuntimeError" in result.detail


def test_a_200_without_a_cookie_is_reported_as_failure() -> None:
    result = _run(FakeTransport(snapshot=_snapshot(200, "welcome")),
                  _config(mode="form", login_url="/login", username="u", password="p"))
    assert result.ok is False
    assert "no Set-Cookie" in result.detail


def test_a_success_marker_can_prove_a_login_without_a_cookie() -> None:
    result = _run(FakeTransport(snapshot=_snapshot(200, "<h1>dashboard</h1>")),
                  _config(mode="form", login_url="/login", username="u", password="p",
                          success_marker="dashboard"))
    assert result.ok is True
    assert "marker found" in result.detail


def test_a_configured_marker_that_is_missing_fails_the_login() -> None:
    result = _run(FakeTransport(snapshot=_snapshot(200, "<h1>try again</h1>")),
                  _config(mode="form", login_url="/login", username="u", password="p",
                          success_marker="dashboard"))
    assert result.ok is False
    assert "marker missing" in result.detail


def test_a_json_login_without_a_cookie_points_at_the_token_case() -> None:
    transport = FakeTransport(snapshot=_snapshot(200, json.dumps({"ok": False})))
    result = _run(transport, _config(mode="json", login_url="/login",
                                     username="u", password="p"))
    assert result.ok is False
    assert "token in the body" in result.detail
    assert transport.sent[0]["headers"]["Content-Type"] == "application/json"


def test_cookie_mode_installs_the_session_without_a_request() -> None:
    transport = FakeTransport()
    result = _run(transport, _config(mode="cookie", cookie="sid=abc"))
    assert result.ok is True
    assert transport.sent == []                       # nothing was sent
    assert result.cookies == ("sid",)


def test_basic_mode_sends_the_encoded_pair() -> None:
    transport = FakeTransport()
    result = _run(transport, _config(mode="basic", username="u", password="p"))
    assert result.ok is True
    expected = base64.b64encode(b"u:p").decode("ascii")
    assert transport.session["headers"]["Authorization"] == "Basic " + expected


def test_a_failed_login_serialises_as_false_not_as_an_empty_string() -> None:
    result = _run(FakeTransport(snapshot=_snapshot(200, 'welcome')),
                  _config(mode='form', login_url='/login', username='u', password='p'))
    assert result.ok is False
    assert result.as_dict()['ok'] is False