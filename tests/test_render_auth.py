"""Rendering must not hand back an anonymous view of an authenticated page.

The renderer drives a browser with a fresh profile, so it carries none of the
scan's cookies. On a login-protected page that means the render lands on the
login wall while the authenticated fetch did not: the render is then worse than
useless, because its links are the ones an outsider sees.
"""

from __future__ import annotations

from lowhunt.crawl import _looks_like_login, _render_hits_a_login_wall

LOGIN = ('<html><body><form action="/login" method="post">'
         '<input name="username"><input type="password" name="password">'
         '</form>login</body></html>')
DASH = ('<html><body><h1>Dashboard</h1>'
        '<form action="/settings" method="post"><input name="nickname"></form>'
        '</body></html>')
SHELL = '<html><body><div id="app"></div></body></html>'


def test_login_shape_is_recognised():
    assert _looks_like_login(LOGIN) is True
    assert _looks_like_login(DASH) is False
    assert _looks_like_login(SHELL) is False


def test_anonymous_render_of_a_protected_page_is_dropped():
    assert _render_hits_a_login_wall(True, DASH, LOGIN) is True


def test_an_ordinary_render_is_kept():
    # the app really is a shell that renders into something useful
    assert _render_hits_a_login_wall(True, SHELL, DASH) is False


def test_without_a_login_the_guard_never_fires():
    # no session configured: a login form in the render *is* the page
    assert _render_hits_a_login_wall(False, DASH, LOGIN) is False
