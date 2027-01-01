"""Session replay: does logout actually invalidate the session?

Logout that only clears the cookie in the browser leaves the session valid on the
server. Anyone who copied the cookie before - a shared machine, a proxy log, an
XSS a week ago - keeps the account until the session expires on its own.

The check performs the whole cycle itself: log in, prove the session works, log
out, then replay the same cookie. The replay is the evidence, and it is evidence
about the server, not about the browser.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

#: Where logout usually lives when the configuration does not name it.
DEFAULT_LOGOUT = "/logout"
DEFAULT_COOKIE = "session"


def _session_cookie(snapshot, name: str) -> str:
    """The value of the named cookie in a Set-Cookie header, or an empty string."""
    if snapshot is None:
        return ""
    from lowhunt.checks.cookies import iter_cookies

    for cookie in iter_cookies(snapshot):
        if cookie.name == name and cookie.value:
            return str(cookie.value)
    return ""


@register
class SessionReplayCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-RPL-001",
        name="Session survives logout (cookie replay still works)",
        severity=Severity.MEDIUM,
        summary=(
            "After logging out, the same session cookie still opens a protected page. "
            "Logout cleared the browser cookie but the server kept the session alive, "
            "so a copy of that cookie taken earlier keeps working until it expires."
        ),
        remediation=(
            "Destroy the session server-side on logout, rotate its identifier, and "
            "expire the cookie with the same attributes it was set with. Keep a short "
            "idle timeout so an abandoned session cannot live for days."
        ),
        cwe=("CWE-613",),
        owasp=("A07:2021",),
        tags=("session", "authentication", "logout"),
        cost=7,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        raw = getattr(ctx.config, "auth", None) or {}
        login_url = str(raw.get("login_url") or "").strip()
        marker = str(raw.get("success_marker") or "").strip()
        protected = [str(p) for p in (raw.get("protected_paths") or [])]
        if not (login_url and marker and protected) or ctx.budget_left < 6:
            return []
        cookie_name = str(raw.get("cookie_name") or DEFAULT_COOKIE)
        logout_url = str(raw.get("logout_url") or DEFAULT_LOGOUT)
        login = urljoin(subject.origin + "/", login_url.lstrip("/"))
        page = urljoin(subject.origin + "/", protected[0].lstrip("/"))
        out = urljoin(subject.origin + "/", logout_url.lstrip("/"))

        entry = await ctx.request(str(raw.get("method") or "POST"), login,
                                  data={str(raw.get("user_field") or "username"):
                                        str(raw.get("username") or ""),
                                        str(raw.get("pass_field") or "password"):
                                        str(raw.get("password") or "")},
                                  cache=False, anonymous=True)
        if entry is None or entry.error or entry.status >= 400:
            return []
        value = _session_cookie(entry, cookie_name)
        if not value:
            return []                     # a JSON login hands back a token, not a cookie
        header = {"Cookie": cookie_name + "=" + value}
        before = await ctx.get(page, headers=header, cache=False, anonymous=True)
        if before is None or before.error or marker not in before.text(40_000):
            return []                     # the session did not work to begin with
        await ctx.request("GET", out, headers=header, cache=False, anonymous=True)
        after = await ctx.get(page, headers=header, cache=False, anonymous=True)
        if after is None or after.error or after.status != 200:
            return []
        if marker not in after.text(40_000):
            return []                     # logout did its job
        return [self.finding(
            url=page,
            summary=(
                "The session cookie still opened " + protected[0] + " after " + out
                + " returned. Logout cleared the browser copy but the server never "
                "invalidated the session, so any earlier copy of that cookie still works."
            ),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=after.request.render(),
                response=after.render_response(600),
                matched=(marker,),
                note="login, logout, then replay with the same cookie; cookie value "
                     "not reported",
            ),
            slot="replay:" + cookie_name,
            title="Session still valid after logout",
            logout_url=out,
        )]

