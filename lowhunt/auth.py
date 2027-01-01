"""Login replay, so the scanner can see what a signed-in user sees.

Five ways in, because five ways is what real applications use:

form    POST a username/password pair as a form; the default. With ``csrf: true``
        the login page is fetched first and its hidden token fields are replayed.
        Without that a Django/Rails/Laravel login fails silently, and every
        authenticated check then runs logged out.
json    POST the same pair as a JSON body, which is what an AJAX login expects.
        Replaying it as a form is why a single-page app could not be signed in
        to at all.
cookie  install a session cookie copied from a browser. The workable option for
        SSO, MFA, or anything that needs a human once.
bearer  install an Authorization: Bearer token.
basic   install HTTP Basic credentials.

The credential is never written to a report. A login result records the URL, the
status and the cookie names, not their values.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from lowhunt.errors import LoginError
from lowhunt.models import Target

MODES = ("form", "json", "cookie", "bearer", "basic")


@dataclass(slots=True)
class LoginResult:
    ok: bool
    status: int = 0
    cookies: tuple[str, ...] = ()
    detail: str = ""
    url: str = ""
    mode: str = "form"

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "cookies": list(self.cookies),
            "detail": self.detail,
            "url": self.url,
            "mode": self.mode,
        }


def _mode(raw: dict) -> str:
    mode = str(raw.get("mode") or "form").strip().lower()
    if mode not in MODES:
        raise LoginError("auth.mode must be one of %s, got %r" % (", ".join(MODES), mode))
    return mode


def settings(config) -> dict[str, Any]:
    """Normalise the auth block; empty dict means no login is configured."""
    raw = getattr(config, "auth", None) or {}
    if not isinstance(raw, dict) or not raw:
        return {}
    mode = _mode(raw)
    base: dict[str, Any] = {
        "mode": mode,
        "protected_paths": [str(p) for p in (raw.get("protected_paths") or [])],
    }
    if mode == "cookie":
        cookie = str(raw.get("cookie") or "").strip()
        if not cookie:
            raise LoginError("auth.mode cookie needs auth.cookie")
        return {**base, "cookie": cookie}
    if mode == "bearer":
        token = str(raw.get("token") or "").strip()
        if not token:
            raise LoginError("auth.mode bearer needs auth.token")
        return {**base, "token": token}
    if mode == "basic":
        user = raw.get("username")
        secret = raw.get("password")
        if secret is None:
            from os import environ
            secret = environ.get("LOWHUNT_PASSWORD")
        if user in (None, "") or secret is None:
            raise LoginError("auth.mode basic needs username and password")
        return {**base, "username": str(user), "password": str(secret)}

    login_url = str(raw.get("login_url") or "").strip()
    if not login_url:
        raise LoginError("auth.login_url is required")
    if not login_url.startswith(("http://", "https://", "/")):
        raise LoginError("auth.login_url must be http(s) or a path")
    username = raw.get("username")
    password = raw.get("password")
    if password is None:
        from os import environ
        password = environ.get("LOWHUNT_PASSWORD")
    if username is None or password is None:
        raise LoginError("auth needs username and password (or LOWHUNT_PASSWORD)")
    return {
        **base,
        "login_url": login_url,
        "insecure": login_url.startswith("http://"),
        "method": str(raw.get("method") or "post").upper(),
        "user_field": str(raw.get("user_field") or "username"),
        "pass_field": str(raw.get("pass_field") or "password"),
        "username": str(username),
        "password": str(password),
        "success_marker": str(raw.get("success_marker") or ""),
        "csrf": bool(raw.get("csrf")),
        "csrf_field": str(raw.get("csrf_field") or ""),
        "extra": dict(raw.get("extra") or {}),
    }

def parse_cookie_header(header: str) -> dict[str, str]:
    """Parse a Cookie header into a jar; a fragment without ``=`` is dropped."""
    jar: dict[str, str] = {}
    for piece in str(header).split(";"):
        name, separator, value = piece.partition("=")
        name = name.strip()
        if name and separator:
            jar[name] = value.strip()
    return jar


def _absolute(url: str, target: Target) -> str:
    if "://" in url:
        return url
    return target.origin + ("" if url.startswith("/") else "/") + url


async def _csrf_fields(transport, url: str, only: str = "") -> dict[str, str]:
    """Hidden fields the login page expects to see echoed back with the credential."""
    snapshot = await transport.request("GET", url, cache=False, anonymous=True)
    if snapshot is None or snapshot.error or not snapshot.is_text:
        return {}
    try:
        from lowhunt.crawl import parse_page
    except Exception:  # pragma: no cover - import guard
        return {}
    page = parse_page(snapshot.text(200_000), url)
    forms = list(getattr(page, "forms", ()) or ())
    if not forms:
        return {}
    wanted = None
    for form in forms:
        names = {field.name for field in form.fields}
        if only and only in names:
            wanted = form
            break
        if any(field.type == "password" for field in form.fields):
            wanted = form
    if wanted is None:
        wanted = forms[0]
    harvested: dict[str, str] = {}
    for field in wanted.fields:
        if field.type not in ("hidden", ""):
            continue
        if not field.name or not field.value:
            continue
        harvested[field.name] = field.value
    return harvested


async def login(transport, config, target: Target) -> LoginResult:
    """Install a session by replaying a login, or by adopting a credential."""
    options = settings(config)
    if not options:
        return LoginResult(ok=False, detail="no auth block configured")
    mode = options["mode"]

    if mode == "cookie":
        jar = parse_cookie_header(options["cookie"])
        if not jar:
            return LoginResult(ok=False, mode=mode,
                               detail="auth.cookie parsed to no pairs")
        transport.apply_session(cookies=jar)
        return LoginResult(ok=True, mode=mode, cookies=tuple(sorted(jar)),
                           detail="operator-supplied cookie installed")

    if mode == "bearer":
        transport.apply_session(headers={"Authorization": "Bearer " + options["token"]})
        return LoginResult(ok=True, mode=mode, detail="bearer token installed")

    if mode == "basic":
        pair = options["username"] + ":" + options["password"]
        token = base64.b64encode(pair.encode("utf-8")).decode("ascii")
        transport.apply_session(headers={"Authorization": "Basic " + token})
        return LoginResult(ok=True, mode=mode, detail="basic credentials installed")

    url = _absolute(options["login_url"], target)
    payload: dict[str, Any] = {
        options["user_field"]: options["username"],
        options["pass_field"]: options["password"],
    }
    if options["csrf"] or options["csrf_field"]:
        for name, value in (await _csrf_fields(transport, url,
                                              options["csrf_field"])).items():
            payload.setdefault(name, value)
    payload.update(options["extra"])

    headers: dict[str, str] = {}
    data: Any = payload
    if mode == "json":
        data = json.dumps(payload)
        headers["Content-Type"] = "application/json"
    try:
        snapshot = await transport.request(
            options["method"], url, data=data, headers=headers or None,
            cache=False, anonymous=True,
        )
    except Exception as exc:  # pragma: no cover - transport already isolates
        return LoginResult(ok=False, mode=mode, url=url,
                           detail="%s: %s" % (type(exc).__name__, exc))
    if snapshot is None or snapshot.error:
        return LoginResult(ok=False, mode=mode, detail="login request failed", url=url)

    names = tuple(sorted({cookie.name for cookie in _cookies(snapshot)}))
    marker = options["success_marker"]
    body = snapshot.text(20_000) if snapshot.is_text else ""
    ok = bool(snapshot.status in (200, 302, 303)
              and (bool(names) or (bool(marker) and marker in body)))  # noqa: E501
    # A marker is proof only when there is a body to look at: a 302 to /account
    # carries none, and treating that as failure made a working login look broken.
    if marker and body and marker not in body:
        ok = False
    detail = "session cookie set" if names else "no Set-Cookie on the login response"
    if marker and body:
        detail += "; marker " + ("found" if marker in body else "missing")
    if mode == "json" and not names:
        detail += "; a JSON login may return a token in the body instead"
    if names:
        transport.adopt_cookies(snapshot)
    return LoginResult(ok=ok, status=snapshot.status, cookies=names,
                       detail=detail, url=url, mode=mode)


def _cookies(snapshot) -> list:
    from lowhunt.checks.cookies import iter_cookies

    return list(iter_cookies(snapshot))


__all__ = ["MODES", "LoginResult", "login", "parse_cookie_header", "settings"]
