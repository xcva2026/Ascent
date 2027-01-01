"""CSRF posture of parsed forms.

A form is reported only when *both* halves of the picture are weak:

* it is state-changing (POST, or a GET form with a verb-like action), and
* it carries no anti-CSRF token field, and
* the site sets no `SameSite=Lax/Strict` cookie that would neutralise the attack.

Requiring all three keeps the finding meaningful. SameSite alone is a real
defence, and a login form without a token is a login-CSRF curiosity rather than
a vulnerability worth a ticket.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity

_TOKEN_FIELD = re.compile(
    r"^(csrf|xsrf|_csrf|_token|authenticity_token|__requestverificationtoken|"
    r"csrfmiddlewaretoken|wpnonce|nonce)$",
    re.I,
)
_TOKEN_IN_NAME = re.compile(r"(csrf|xsrf|verification|authenticity|antiforgery)", re.I)


def _form_has_token(form) -> bool:
    for field in form.fields:
        if _TOKEN_FIELD.match(field.name.strip()) or _TOKEN_IN_NAME.search(field.name):
            return True
    return False


_VERB_ACTION = re.compile(
    r"(delete|remove|update|edit|save|create|transfer|pay|logout|unsubscribe)"
)


def _state_changing(form) -> bool:
    method = (form.method or "get").lower()
    if method == "post":
        return True
    action = (form.action or "").lower()
    return bool(_VERB_ACTION.search(action))


def _samesite_defended(snapshot) -> bool:
    """True when every session-looking cookie is SameSite=Lax/Strict."""
    from lowhunt.checks.cookies import iter_cookies

    saw_session = False
    for cookie in iter_cookies(snapshot):
        name = cookie.name.lower()
        if not re.search(r"(sess|sid|auth|token|login)", name):
            continue
        saw_session = True
        value = cookie.get("samesite").lower()
        if value not in ("lax", "strict"):
            return False
    return saw_session


@register
class CsrfFormCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-CSR-001",
        name="State-changing form without anti-CSRF token",
        severity=Severity.LOW,
        summary=(
            "A POST form that performs a state change carries no anti-CSRF token, and "
            "the site does not set a `SameSite=Lax/Strict` attribute on its session "
            "cookies. A third-party page can therefore submit the form on the "
            "victim's behalf."
        ),
        remediation=(
            "Add a per-session synchroniser token (or a double-submit cookie) validated "
            "server-side, and set `SameSite=Lax` on session cookies as defence in "
            "depth. Both, not either."
        ),
        cwe=("CWE-352",),
        owasp=("A01:2021",),
        tags=("csrf", "forms"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error or not subject.forms:
            return []
        if _samesite_defended(snap):
            return []

        findings: list[Finding] = []
        for form in subject.forms:
            if not _state_changing(form):
                continue
            if _form_has_token(form):
                continue
            if not form.fields:
                continue
            findings.append(self.finding(
                url=subject.url,
                summary=(
                    f"`{form.method.upper()} {form.action or '(self)'}` has "
                    f"{len(form.fields)} field(s) and no token field."
                ),
                evidence=Evidence(
                    request=snap.request.render(),
                    matched=tuple(form.parameter_names)[:12],
                    note=(
                        f"Form method={form.method!r} action={form.action!r}. "
                        "No field name matched a CSRF-token pattern, and no "
                        "SameSite=Lax/Strict session cookie was observed."
                    ),
                ),
                slot=f"csrf-form:{form.action}:{form.method}",
                title="CSRF token missing on a state-changing form",
                confidence=Confidence.TENTATIVE,
            ))
        return findings
