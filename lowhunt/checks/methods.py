"""HTTP method surface.

Two independent questions:

* Which verbs does the server advertise? ``Allow`` on an ``OPTIONS`` response is
  a declaration of intent; ``PUT``/``DELETE``/``PATCH`` on a static site is a
  configuration accident.
* Does ``TRACE`` echo the request back? That is the one verb whose *own*
  behaviour is the vulnerability (Cross-Site Tracing), so it is verified rather
  than inferred.

State-changing verbs are declared, not exercised, by default: a scanner that
PUTs to a live site is a scanner that overwrites things. With ``--aggressive``
the declaration is *verified* instead of trusted - one PUT to a random path that
did not exist before the probe, followed by a DELETE of whatever was created.
That keeps the finding honest ("the verb is advertised" vs "the verb works")
without ever touching an existing resource.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target


_RISKY = {"put", "delete", "patch", "trace", "connect", "propfind"}

#: verbs the aggressive probe may exercise (write, then clean up)
_WRITE_VERBS = ("put", "delete")


@register
class HttpMethodCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-MTD-001",
        name="Dangerous HTTP methods advertised",
        severity=Severity.LOW,
        summary=(
            "The server advertises state-changing or tunnelling verbs in its `Allow` "
            "header. `PUT`/`DELETE` on a content site usually means an "
            "unauthenticated write path exists, and `CONNECT` turns the server into "
            "a proxy hop."
        ),
        remediation=(
            "Allow only the verbs the application implements (`GET, HEAD, POST, "
            "OPTIONS`), return `405` for everything else, and disable WebDAV "
            "(`PROPFIND`, `PROPPATCH`, `MKCOL`) unless it is a requirement."
        ),
        cwe=("CWE-650", "CWE-16"),
        owasp=("A05:2021",),
        tags=("methods", "misconfig"),
        cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        findings: list[Finding] = []
        for target_url in (subject.root, subject.url or subject.root):
            snap = await ctx.request("OPTIONS", target_url, cache=False)
            if snap is None or snap.error:
                continue
            allow = snap.header("allow")
            if not allow:
                continue
            verbs = {v.strip().lower() for v in allow.split(",") if v.strip()}
            risky = sorted(verbs & _RISKY)
            if not risky:
                continue
            findings.append(self.finding(
                url=target_url,
                summary=f"Allow header advertises {', '.join(v.upper() for v in risky)}.",
                evidence=Evidence(
                    request=snap.request.render(),
                    response=f"allow: {allow}",
                    matched=(f"allow: {allow}",),
                ),
                slot="methods-allow",
            ))
            if ctx.config.aggressive:
                findings.extend(await self._verify_write(ctx, subject, verbs))
            break
        return findings

    async def _verify_write(
        self, ctx: CheckContext, subject: Target, verbs: set[str]
    ) -> list[Finding]:
        """Prove an advertised write verb really writes. Opt-in: --aggressive.

        The probe targets a random path that did not exist, so nothing can be
        overwritten, and anything created is deleted again immediately. A 401,
        403, 405 or 501 answer means the verb is gated or unimplemented, which is
        the expected, safe outcome and produces no finding.
        """
        if not (verbs & set(_WRITE_VERBS)):
            return []
        token = ctx.fresh_token("aw")
        probe_url = ctx.url(f"/{token}.txt")
        put = await ctx.request(
            "PUT",
            probe_url,
            data=f"lowhunt write probe {token}\n",
            headers={"Content-Type": "text/plain"},
            cache=False,
        )
        if put is None or put.error or put.status not in (200, 201, 202, 204):
            return []
        # Never leave the artefact behind, even though it only ever held a marker.
        delete = await ctx.request("DELETE", probe_url, cache=False)
        cleaned = delete is not None and not delete.error and 200 <= delete.status < 300
        return [self.finding(
            url=probe_url,
            summary=(
                f"An unauthenticated PUT to a previously non-existent path was "
                f"accepted (status {put.status})"
                + ("; the probe file was deleted afterwards." if cleaned
                   else "; the probe file could not be deleted.")
            ),
            severity=Severity.MEDIUM,
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=put.request.render(),
                response=put.render_response(400),
                matched=("PUT accepted", f"status {put.status}"),
                note=(
                    "Sent only because --aggressive was given, and only to a random "
                    "path that did not exist before the probe."
                ),
            ),
            slot="methods-write",
            title="Unauthenticated write verb accepted",
        )]


@register
class TraceEnabledCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-MTD-002",
        name="HTTP TRACE enabled (Cross-Site Tracing)",
        severity=Severity.LOW,
        summary=(
            "The server answers `TRACE` by echoing the request back. Combined with "
            "script access to `XMLHttpRequest`, this historically allows reading "
            "`HttpOnly` cookies and `Authorization` headers that JavaScript cannot "
            "otherwise see."
        ),
        remediation="Return `405` for `TRACE` (Apache: `TraceEnable off`).",
        cwe=("CWE-693",),
        owasp=("A05:2021",),
        tags=("methods", "misconfig"),
        cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        marker = ctx.fresh_token("trace")
        snap = await ctx.request(
            "TRACE",
            subject.root,
            headers={"X-Lowhunt-Probe": marker, "Max-Forwards": "0"},
            cache=False,
        )
        if snap is None or snap.error:
            return []
        if snap.status not in (200, 405, 501):
            return []
        if snap.status in (405, 501):
            return []
        body = snap.text(20_000)
        if "trace" not in body.lower():
            return []
        if marker not in body and "x-lowhunt-probe" not in body.lower():
            return []
        return [self.finding(
            url=subject.root,
            summary="TRACE is answered and echoes the request back verbatim.",
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(500),
                matched=("TRACE echoed",),
            ),
            slot="trace-echo",
            confidence=Confidence.CONFIRMED,
        )]
