"""Session fixation: does the server honour a session id the visitor chose?

Fixation is not about stealing a cookie, it is about the server accepting one.
The test sends an id of our own choosing to the login endpoint and then asks for
a protected page with that same id. If the page answers as a signed-in user, the
server never issued the session - the visitor did, and an attacker who planted the
id beforehand now shares it.

This only runs when a login is configured: without credentials there is nothing to
fixate, and reporting on a guess would be exactly the kind of finding that makes a
scanner untrustworthy.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

#: The cookie name used when the configuration does not name one. Every framework
#: has its own default; this is the commonest and the config overrides it.
DEFAULT_COOKIE = "session"


def _auth(ctx) -> dict:
    raw = getattr(ctx.config, "auth", None) or {}
    return raw if isinstance(raw, dict) else {}


@register
class SessionFixationCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-FIX-001",
        name="Session fixation: the server adopts a client-chosen session id",
        severity=Severity.HIGH,
        summary=(
            "After a login, a protected page answers as signed in using a session id "
            "the scanner invented. The server never issued that id, so whoever plants "
            "one beforehand is signed in as the next visitor who authenticates with "
            "it, without ever seeing the password."
        ),
        remediation=(
            "Issue a new session identifier on every privilege change, invalidate the "
            "old one, and ignore any session id supplied by the client before the "
            "login completes."
        ),
        cwe=("CWE-384",),
        owasp=("A07:2021",),
        tags=("session", "authentication", "fixation"),

        cost=4,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        auth = _auth(ctx)
        marker = str(auth.get("success_marker") or "").strip()
        login_url = str(auth.get("login_url") or "").strip()
        protected = [str(p) for p in (auth.get("protected_paths") or [])]
        if not (marker and login_url and protected):
            return []                     # nothing to fixate without a login
        if ctx.budget_left <= 3:
            return []
        cookie_name = str(auth.get("cookie_name") or DEFAULT_COOKIE)
        planted = "lhfix" + ctx.fresh_token("f")
        header = {"Cookie": cookie_name + "=" + planted}
        url = login_url if "://" in login_url else urljoin(subject.origin + "/",
                                                           login_url.lstrip("/"))
        login = await ctx.request(str(auth.get("method") or "POST"), url,
                                  data={str(auth.get("user_field") or "username"):
                                        str(auth.get("username") or ""),
                                        str(auth.get("pass_field") or "password"):
                                        str(auth.get("password") or "")},
                                  headers=header, cache=False, anonymous=True)
        if login is None or login.error or login.status >= 400:
            return []
        page_url = urljoin(subject.origin + "/", protected[0].lstrip("/"))
        page = await ctx.get(page_url, headers=header, cache=False, anonymous=True)
        if page is None or page.error or page.status != 200 or not page.is_text:
            return []
        if marker not in page.text(40_000):
            return []                     # the planted id bought nothing: correct
        return [self.finding(
            url=page_url,
            summary=(
                "A protected page answered as signed in while using a session id the "
                "scanner chose (" + cookie_name + "=lhfix...). The login never needed "
                "to issue that id, so an attacker can plant one and share the session."
            ),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=login.request.render(),
                response=page.render_response(600),
                matched=(marker,),
                note="planted session id was honoured after login; cookie value not "
                     "reported",
            ),
            slot="fixation:" + cookie_name,
            title="Session fixation via a client-chosen " + cookie_name + " id",
            cookie_name=cookie_name,
        )]

