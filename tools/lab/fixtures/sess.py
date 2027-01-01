"""WSTG-SESS: session management.

The first family to be served, chosen because it needs nothing but a response: no
second identity, no TLS listener, no request budget. Five cookie rules and the CSRF
form rule, each isolated on its own path so a miss points at one rule and not at a
tangle of overlapping conditions.

Each path answers with every attribute a quiet cookie needs, minus the one under
test. Two rules legitimately overlap on /csrf-cookie (a CSRF-named cookie without
SameSite trips both the generic SameSite rule and the CSRF-cookie rule), which is
why that defect declares two expectations instead of one.

Roadmap: served by tools/lab/run.py; still being verified against the registry.
Depends on: lab.defects.
Blocks: the per-family recall number for SESS.
"""

from __future__ import annotations

from lab.defects import Defect

HTML = "Content-Type", "text/html; charset=utf-8"

HOME = """<html><body><h1>session lab</h1>
<ul>
<li><a href="/sess-httponly">login (no HttpOnly)</a></li>
<li><a href="/sess-maxage">login (two-year session)</a></li>
<li><a href="/sess-path">login (no Path)</a></li>
<li><a href="/sess-samesite">login (no SameSite)</a></li>
<li><a href="/csrf-cookie">double-submit cookie</a></li>
<li><a href="/sess-prefix">prefixed cookie</a></li>
<li><a href="/cookie-scope">subdomain cookie</a></li>
<li><a href="/token-get">search</a></li>
<li><a href="/profile">profile form</a></li>
</ul></body></html>"""

PROFILE = """<html><body><h1>profile</h1>
<form method="post" action="/profile">
  <input name="display_name" value="alice">
  <input name="email" value="alice@example.test">
  <button type="submit">save</button>
</form></body></html>"""

DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-SESS-001",
        family="WSTG-SESS",
        path="/sess-httponly",
        expects=("LH-CKI-002",),
        summary="session cookie without HttpOnly, every other attribute correct",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-002",
        family="WSTG-SESS",
        path="/sess-maxage",
        expects=("LH-CKI-006",),
        summary="session cookie with Max-Age of two years",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-003",
        family="WSTG-SESS",
        path="/sess-path",
        expects=("LH-CKI-007",),
        summary="session cookie set without an explicit Path",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-004",
        family="WSTG-SESS",
        path="/sess-samesite",
        expects=("LH-CKI-003",),
        summary="session cookie without SameSite",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-005",
        family="WSTG-SESS",
        path="/csrf-cookie",
        expects=("LH-CKI-003", "LH-CKI-008"),
        summary="CSRF double-submit cookie without SameSite: both rules apply",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-006",
        family="WSTG-SESS",
        path="/profile",
        expects=("LH-CSR-001",),
        summary="state-changing POST form with no anti-CSRF token and no SameSite cookie",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-008",
        family="WSTG-SESS",
        path="/cookie-scope",
        expects=("LH-CKI-004",),
        summary="cookie scoped to a parent domain every sibling can set",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-009",
        family="WSTG-SESS",
        path="/token-get",
        expects=("LH-FRM-003",),
        summary="anti-CSRF token submitted with GET",
        milestone="seeded",
    ),
    Defect(
        id="LAB-SESS-007",
        family="WSTG-SESS",
        path="/sess-prefix",
        expects=("LH-CKI-005",),
        summary="__Host- cookie carrying a Domain and no Secure",
        milestone="seeded",
    ),
)

#: path -> (status, body, headers). Static on purpose: a session lab is shapes, not logic.
ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, (HTML,)),
    "/sess-httponly": (
        200,
        "<html><body>signed in</body></html>",
        (HTML, ("Set-Cookie", "sid=8f14e45fceea; Path=/; SameSite=Lax")),
    ),
    "/sess-maxage": (
        200,
        "<html><body>signed in</body></html>",
        (HTML, ("Set-Cookie", "sid=8f14e45fceea; Path=/; HttpOnly; SameSite=Lax; Max-Age=63072000")),
    ),
    "/sess-path": (
        200,
        "<html><body>signed in</body></html>",
        (HTML, ("Set-Cookie", "sid=8f14e45fceea; HttpOnly; SameSite=Lax")),
    ),
    "/sess-samesite": (
        200,
        "<html><body>signed in</body></html>",
        (HTML, ("Set-Cookie", "sid=8f14e45fceea; Path=/; HttpOnly")),
    ),
    "/csrf-cookie": (
        200,
        "<html><body>form with double submit</body></html>",
        (HTML, ("Set-Cookie", "csrf_token=11aa22bb; Path=/; HttpOnly")),
    ),
    "/profile": (200, PROFILE, (HTML,)),
    #: Domain=0.0.1 is a suffix of 127.0.0.1, so every sibling host can set it.
    "/cookie-scope": (
        200,
        "<html><body>signed in</body></html>",
        (HTML, ("Set-Cookie", "sid=8f14e45fceea; Domain=.0.0.1; Path=/; HttpOnly; SameSite=Lax")),
    ),
    #: A CSRF token in a GET form ends up in the URL, logs and Referer.
    "/token-get": (
        200,
        '<html><body><form method="get" action="/search">'
        '<input name="q"><input type="hidden" name="csrf_token" value="a1b2c3">'
        "</form></body></html>",
        (HTML,),
    ),
    #: __Host- promises Secure + Path=/ + no Domain. This one has a Domain and no
    #: Secure, so browsers on a strict stack drop the session outright.
    "/sess-prefix": (
        200,
        "<html><body>signed in</body></html>",
        (HTML, ("Set-Cookie", "__Host-sid=8f14e45fceea; Domain=lab.test; Path=/; HttpOnly; SameSite=Lax")),
    ),
}

__all__ = ["DEFECTS", "ROUTES"]
