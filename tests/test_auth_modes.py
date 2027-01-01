"""The four ways in that are not a form replay."""

from __future__ import annotations

import base64
import json

import pytest

from conftest import make_snapshot, run

from lowhunt import auth as auth_module
from lowhunt.config import ScanConfig
from lowhunt.errors import LoginError
from lowhunt.models import Target

SITE = "https://shop.example.com"
LOGIN = SITE + "/login"


class Stub:
    """Records what the login asked for and answers with canned snapshots."""

    def __init__(self, responses=None) -> None:
        self.requests: list[tuple[str, str, dict]] = []
        self.cookies: dict[str, str] = {}
        self.headers: dict[str, str] = {}
        self.adopted: list[object] = []
        self.responses = responses or {}

    async def request(self, method, url, **kwargs):
        self.requests.append((method, url, kwargs))
        answer = self.responses.get((method, url))
        if callable(answer):
            return answer(url, kwargs)
        if answer is not None:
            return answer
        return make_snapshot(url, status=200, body="ok")

    def apply_session(self, *, cookies=None, headers=None) -> None:
        self.cookies.update(cookies or {})
        self.headers.update(headers or {})

    def adopt_cookies(self, snapshot) -> None:
        self.adopted.append(snapshot)


def config(**auth) -> ScanConfig:
    return ScanConfig(targets=[SITE], rate=0, formats=[], auth=auth)


def do_login(transport, **auth):
    return run(auth_module.login(transport, config(**auth), Target.parse(SITE)))


def test_json_mode_posts_a_json_body() -> None:
    transport = Stub({("POST", LOGIN): make_snapshot(
        LOGIN, status=200, body="{}",
        headers={"Content-Type": "application/json"},
        set_cookies=("session=abc; Path=/",))})
    result = do_login(transport, mode="json", login_url="/login",
                      username="u", password="p", extra={"tenant": "t1"})
    method, url, kwargs = transport.requests[0]
    assert (method, url) == ("POST", LOGIN)
    body = json.loads(kwargs["data"])
    assert body == {"username": "u", "password": "p", "tenant": "t1"}
    assert kwargs["headers"]["Content-Type"] == "application/json"
    assert result.ok and result.mode == "json"
    assert "session" in result.cookies


def test_csrf_token_from_the_login_page_is_replayed() -> None:
    page = ('<html><body><form method="post" action="/login">'
            '<input type="hidden" name="csrf_token" value="tok-123">'
            '<input type="text" name="username">'
            '<input type="password" name="password"></form></body></html>')
    transport = Stub({
        ("GET", LOGIN): make_snapshot(LOGIN, body=page,
                                      headers={"Content-Type": "text/html"}),
        ("POST", LOGIN): make_snapshot(LOGIN, status=302,
                                       set_cookies=("session=abc; Path=/",)),
    })
    result = do_login(transport, login_url="/login", username="u", password="p",
                      csrf=True)
    payload = transport.requests[-1][2]["data"]
    assert payload["csrf_token"] == "tok-123"
    assert payload["username"] == "u"
    assert result.ok


def test_csrf_field_selects_the_form_and_replays_its_hidden_fields() -> None:
    page = ('<form method="post" action="/login">'
            '<input type="hidden" name="csrf_token" value="one">'
            '<input type="hidden" name="other" value="two">'
            '<input type="password" name="password"></form>')
    transport = Stub({
        ("GET", LOGIN): make_snapshot(LOGIN, body=page,
                                      headers={"Content-Type": "text/html"}),
        ("POST", LOGIN): make_snapshot(LOGIN, status=302,
                                       set_cookies=("session=abc;",)),
    })
    do_login(transport, login_url="/login", username="u", password="p",
             csrf_field="csrf_token")
    payload = transport.requests[-1][2]["data"]
    # The named field chooses WHICH form to replay; its other hidden fields come
    # along, because frameworks emit several (_token plus a return_to, say) and
    # dropping them makes the replay fail exactly like not sending the token.
    assert payload["csrf_token"] == "one"
    assert payload["other"] == "two"


def test_cookie_mode_sends_no_request_at_all() -> None:
    transport = Stub()
    result = do_login(transport, mode="cookie",
                      cookie="sid=abc; theme=dark; broken")
    assert transport.requests == []
    assert transport.cookies == {"sid": "abc", "theme": "dark"}
    assert result.ok and result.cookies == ("sid", "theme")


def test_bearer_mode_installs_the_header() -> None:
    transport = Stub()
    result = do_login(transport, mode="bearer", token="jwt-here")
    assert transport.headers["Authorization"] == "Bearer jwt-here"
    assert transport.requests == []
    assert result.ok and result.mode == "bearer"


def test_basic_mode_installs_a_base64_pair() -> None:
    transport = Stub()
    do_login(transport, mode="basic", username="u", password="p")
    expected = "Basic " + base64.b64encode(b"u:p").decode()
    assert transport.headers["Authorization"] == expected


def test_an_unknown_mode_is_rejected_before_any_request() -> None:
    with pytest.raises(LoginError):
        auth_module.settings(config(mode="sso", login_url="/login"))


def test_a_bare_json_login_says_a_token_may_be_in_the_body() -> None:
    transport = Stub({("POST", LOGIN): make_snapshot(
        LOGIN, status=200, body='{"token": "x"}',
        headers={"Content-Type": "application/json"})})
    result = do_login(transport, mode="json", login_url="/login",
                      username="u", password="p", success_marker="token")
    assert "token in the body" in result.detail


def test_the_credential_never_reaches_the_result() -> None:
    transport = Stub({("POST", LOGIN): make_snapshot(
        LOGIN, status=302, set_cookies=("session=abc;",))})
    result = do_login(transport, login_url="/login", username="u", password="p")
    blob = json.dumps(result.as_dict())
    assert "p" != blob and "secret" not in blob
    assert "abc" not in blob            # cookie values stay out of the report too
