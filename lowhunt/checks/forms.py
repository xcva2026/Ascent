"""Form transport safety: where credentials go after the user types them.

Two failures, both plain from the parsed form alone and both common:

* credentials submitted with ``GET`` - they land in access logs, browser
  history, and the ``Referer`` header of every third-party request the next page
  makes;
* credentials submitted to another origin - the password leaves the site.

Both are reported only when a *password* field is present. A search form with
``method=get`` is not a finding, and pretending otherwise is how reports get
muted.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import host_of


def _password_fields(form) -> list:
    return [f for f in form.fields if (f.type or "").lower() == "password"]


@register
class CredentialsViaGetCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-FRM-001",
        name="Credentials submitted with GET or over plaintext HTTP",
        severity=Severity.MEDIUM,
        summary=(
            "A form containing a password field submits with `method=get`, or posts "
            "to a plaintext `http://` action. In the GET case the password becomes "
            "part of the URL: it is written to the access log, kept in browser "
            "history, and leaked to every third party through `Referer`. In the "
            "HTTP case it crosses the network readable by anyone on the path."
        ),
        remediation=(
            "Use `method=\"post\"` with an `https://` action. If a GET endpoint must "
            "accept a credential (e.g. a legacy SSO callback), exchange it for a "
            "short-lived code server-side and never log the query string."
        ),
        cwe=("CWE-598", "CWE-319"),
        owasp=("A02:2021", "A04:2021"),
        tags=("forms", "credentials", "transport"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []

        findings: list[Finding] = []
        for form in subject.forms:
            passwords = _password_fields(form)
            if not passwords:
                continue
            method = (form.method or "get").lower()
            action = form.action or ""
            names = tuple(f.name for f in passwords)

            if method == "get":
                findings.append(self.finding(
                    url=subject.url,
                    summary=(
                        f"A form with {len(passwords)} password field(s) uses GET "
                        f"to `{action or '(self)'}`."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        matched=names,
                        note=(
                            "method=\"get\" puts the password into the query string. "
                            "Check whether the endpoint also logs query strings - if "
                            "it does, this is a log-borne credential exposure."
                        ),
                    ),
                    slot="password-get",
                    title="Password field submitted via GET",
                ))

            if ctx.target.scheme == "https" and action.lower().startswith("http://"):
                # On a plain-http target this is not a per-form defect - the whole
                # site is http, and LH-TLS-002 already says so.
                findings.append(self.finding(
                    url=subject.url,
                    summary=f"A credential form on an HTTPS page posts to plaintext `{action}`.",
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        matched=(action,),
                    ),
                    slot="password-plaintext-action",
                    title="Password form posts over plaintext HTTP",
                ))
        return findings


@register
class ForeignCredentialActionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-FRM-002",
        name="Credential form submits to a third-party origin",
        severity=Severity.MEDIUM,
        summary=(
            "A form that collects a password sends it to a host outside the scanned "
            "site's scope. Legitimate in a few arrangements (hosted checkout, "
            "delegated identity), but it is also the exact shape of a skimmer "
            "injected into a checkout page - so it must be explained, not assumed."
        ),
        remediation=(
            "Confirm the destination is an intended identity or payment provider. "
            "If it is, pin it: restrict the form target in CSP with "
            "`form-action https://provider.example`, and keep the third-party "
            "script inventory small. If it is not intended, treat the page as "
            "compromised."
        ),
        cwe=("CWE-346", "CWE-1004"),
        owasp=("A01:2021",),
        tags=("forms", "credentials", "third-party"),
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        snap = subject.snapshot
        if snap.error:
            return []

        findings: list[Finding] = []
        for form in subject.forms:
            if not _password_fields(form):
                continue
            action = form.action or ""
            host = host_of(action)
            if not host:
                continue
            if ctx.scope.allows_host(host):
                continue
            findings.append(self.finding(
                url=subject.url,
                summary=f"Password form posts to `{host}`, outside the target scope.",
                confidence=Confidence.TENTATIVE,
                evidence=Evidence(
                    request=snap.request.render(),
                    matched=(action,),
                    note=(
                        "Reported as a lead, not a verdict: hosted payment and "
                        "federated login legitimately post off-site. Confirm the "
                        "provider is expected before escalating."
                    ),
                ),
                slot=f"foreign-action:{host}",
                title="Credential form targets an external origin",
            ))
        return findings
