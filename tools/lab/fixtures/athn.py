"""WSTG-ATHN: authentication.

The first family that needs a session on one side and not the other: the protected
page answers identically to a logged-in user and to nobody at all, which is the defect
itself. The runner writes an auth block and logs in once (--auth) before scanning, so
the comparison the rule makes is real rather than two anonymous requests that happen
to look the same.

Three rows, not four: the planned cookie row duplicated SESS-001 and a rule counted
twice inflates the denominator without adding proof.

Roadmap: served by tools/lab/run.py --auth.
Depends on: lab.defects, fixtures.conf.BASE, lowhunt.auth.
Blocks: the per-family recall number for ATHN, and the shape ATHZ will reuse.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE

DEFAULT_HEADERS = BASE

HOME = """<html><body><h1>account portal</h1>
<ul><li><a href="/login">sign in</a></li>
<li><a href="/account">account</a></li>
<li><a href="/quick-login">legacy sign in</a></li>
<li><a href="/token">devices</a></li>
<li><a href="/oauth/authorize?client_id=web&response_type=code&redirect_uri=*">sso</a></li>
</ul></body></html>"""

LOGIN = """<html><body><h1>sign in</h1>
<form method="post" action="/login">
  <input name="username"><input type="password" name="password">
  <button type="submit">sign in</button>
</form></body></html>"""

#: Credentials accepted, page acknowledged. No CSRF token: that is SESS's problem.
SIGNED_IN = "<html><body><h1>Signed in</h1><p>welcome back, alice</p></body></html>"

#: The protected page. Deliberately identical for everybody: the authorisation
#: decision never happens, which is exactly what LH-AUT-001 looks for.
ACCOUNT = (
    #: The configured login marker lives here too: a fixation probe asks "did this
    #: page answer as signed in", and this is that page.
    "<html><body><h1>Signed in</h1><h2>Your account</h2>"
    "<p>balance: 128.00</p><p>plan: team</p>"
    "<p>invoices: 3</p><p>api key: sk-live-abc</p>"
    "<p>support: help@example.test</p></body></html>"
)

#: A token the front end keeps in a script, unsigned and without an expiry.
WEAK_JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.c2ln"

TOKEN_PAGE = (
    "<html><body><h1>devices</h1>"
    '<script>var sessionToken = "' + WEAK_JWT + '";</script>'
    "</body></html>"
)


#: A gate that matches the exact path: "/private/" is served by the same handler and
#: never reaches the check, which is the whole point of the row.
PRIVATE = "<html><body><h1>private area</h1><p>internal notes</p></body></html>"

#: Live sessions. The logout endpoint below deliberately forgets to remove one,
#: which is the defect LH-RPL-001 reports.
SESSIONS: set = set()
SESSION_AREA = "<html><body><h1>Signed in</h1><p>session area</p></body></html>"


def _cookie(headers, name="session"):
    for piece in ((headers or {}).get("Cookie") or "").split(";"):
        key, _, value = piece.strip().partition("=")
        if key == name and value:
            return value
    return ""


def handle(path: str, query: dict[str, list[str]], headers: dict[str, str] = None):
    """The gate, the session area, and a logout that forgets to invalidate."""
    if path == "/private":
        return 401, "<html><body>login required</body></html>", BASE
    if path == "/session-area":
        if _cookie(headers) in SESSIONS:
            return 200, SESSION_AREA, BASE
        return 401, "<html><body>login required</body></html>", BASE
    if path == "/logout":
        #: The defect: the cookie is cleared in the response, the session is not.
        return 200, "<html><body>signed out</body></html>", BASE + (
            ("Set-Cookie", "session=; Path=/; Max-Age=0"),)
    return None


def handle_post(path: str, form: dict[str, list[str]], raw: bytes = b"",
                headers: dict[str, str] = None):
    """Accept the credential, and keep the session id the client already had.

    Keeping it is session fixation: the id never rotates at the privilege change,
    so whoever planted one beforehand shares the session. That is why this handler
    reads headers at all.
    """
    if path != "/login":
        return None
    user = (form.get("username") or [""])[0]
    secret = (form.get("password") or [""])[0]
    if user == "alice" and secret == "hunter2":
        presented = _cookie(headers)
        if not presented:
            import secrets as _secrets
            presented = "s" + _secrets.token_hex(6)
        SESSIONS.add(presented)
        for piece in ((headers or {}).get("Cookie") or "").split(";"):
            name, _, value = piece.strip().partition("=")
            if name == "session" and value:
                presented = value
                break
        return 200, SIGNED_IN, ((
            "Set-Cookie",
            "session=" + presented + "; Path=/; HttpOnly; SameSite=Lax"),)
    #: User enumeration: the login tells the caller whether the account exists.
    if user != "alice":
        return 401, "<html><body>unknown user</body></html>", BASE
    return 401, "<html><body>bad credentials</body></html>", BASE


DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-ATHN-012",
        family="WSTG-ATHN",
        path="/session-area",
        expects=("LH-RPL-001",),
        summary="logout clears the cookie but the session keeps working",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-011",
        family="WSTG-ATHN",
        path="/private",
        expects=("LH-ATB-001",),
        summary="the gate matches /private exactly; /private/ is served without it",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-010",
        family="WSTG-ATHN",
        path="/account",
        expects=("LH-FIX-001",),
        summary="the login keeps the session id the client presented",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-001",
        family="WSTG-ATHN",
        path="/account",
        expects=("LH-AUT-001",),
        summary="protected page answers 200 with the same body and no session",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-002",
        family="WSTG-ATHN",
        path="/quick-login",
        expects=("LH-FRM-001",),
        summary="legacy sign-in form submits the password with GET",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-004",
        family="WSTG-ATHN",
        path="/oauth/authorize?client_id=",
        expects=("LH-OAU-001",),
        summary="authorization request carries client_id and response_type but no state",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-005",
        family="WSTG-ATHN",
        path="/oauth/authorize?redirect_uri=",
        expects=("LH-OAU-002",),
        summary="redirect_uri carries a wildcard",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-003",
        family="WSTG-ATHN",
        path="/token",
        expects=("LH-TOK-001",),
        summary="session JWT declares alg=none and carries no exp",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-006",
        family="WSTG-ATHN",
        path="/weak-jwt",
        expects=("LH-TOK-004",),
        summary="the page carries a JWT signed with the key changeme",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-013",
        family="WSTG-ATHN",
        path="/login",
        expects=("LH-ATH-001",),
        summary="five failed logins return identical responses with no throttling",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHN-014",
        family="WSTG-ATHN",
        path="/login",
        expects=("LH-ATH-002",),
        summary="a real username and a nonexistent one get different error messages",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME + '<p><a href="/weak-jwt">session</a></p>', BASE),
    #: a page shipping a JWT signed with a dictionary key (LH-TOK-004)
    "/weak-jwt": (200, '<html><body><h1>weak jwt</h1>'
                  '<script>var session = "'
                  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInJvbGUiOiJ1c2V'
                  'yIn0.FJLtzwhAeDTzkYVN3wq58zYJS0_XvlyX2eFZbLEDOxo'
                  '";</script></body></html>', BASE),
    "/login": (200, LOGIN, BASE),
    "/account": (200, ACCOUNT, BASE + (("Set-Cookie", "session=ok; Path=/; HttpOnly; SameSite=Lax"),)),
    "/quick-login": (
        200,
        '<html><body><form method="get" action="/login">'
        '<input name="username"><input type="password" name="password">'
        "</form></body></html>",
        BASE,
    ),
    #: The bypass: the same handler, addressed one character differently.
    "/private/": (200, PRIVATE, BASE),
    "/session-area": (401, "<html><body>login required</body></html>", BASE),
    "/token": (200, TOKEN_PAGE, BASE),
    "/oauth/authorize": (
        200,
        "<html><body><h1>consent</h1><p>an app wants to read your profile</p></body></html>",
        BASE,
    ),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES", "handle", "handle_post"]
