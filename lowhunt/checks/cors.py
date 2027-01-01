"""CORS misconfiguration.

The whole bug class here is "the server trusted an Origin it should not have".
Detection is differential: send the same request with several forged ``Origin``
values and compare the ``Access-Control-Allow-Origin`` that comes back.

Variants matter because the *broken validator* differs by shape:

* ``evil.example``        - no validation at all (pure reflection)
* ``target.evil.example`` - suffix check (`endsWith(host)` without the dot)
* ``eviltarget``          - prefix check   (`startsWith(host)`)
* ``null``                - sandboxed iframe / `data:` URL origin

Only the variations that actually come back reflected are reported, so a
correctly configured site produces zero findings instead of four "maybe"s.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

# Responses the CORS probe already fetched, published for the zero-cost
# observation rules. The page lane never sends an Origin header, so a rule
# such as LH-COR-003 (ACAO: null) can only fire if somebody hands it the probe
# response - without this hand-off it is dead code on every real scan while its
# unit test still passes. The list is capped: a rule that costs no request must
# not turn into an unbounded rescan of the target.
_REUSE_KEY = "observations.reusable"
_REUSE_CAP = 4


def _reuse_response(ctx: CheckContext, url: str, snap) -> None:
    """Publish one CORS probe response for the observation lane."""
    if not snap.header("access-control-allow-origin").strip():
        return
    #: one entry per URL. The same probe is repeated with four forged Origins, so
    #: keeping every variant filled the cap with a single endpoint and crowded out
    #: the rest - /api/rates never reached the observation lane because of it.
    current = [(seen_url, seen_snap) for seen_url, seen_snap in
               (ctx.scratch_get(_REUSE_KEY, ()) or ()) if seen_url != url]
    if len(current) >= _REUSE_CAP:
        return
    current.append((url, snap))
    ctx.scratch_set(_REUSE_KEY, tuple(current))


@register
class CorsReflectionCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-COR-001",
        name="CORS trusts an attacker-controlled Origin",
        severity=Severity.MEDIUM,
        summary=(
            "The response echoes back an `Origin` the site does not control and, "
            "with `Access-Control-Allow-Credentials: true`, lets any website the "
            "victim visits read authenticated responses from this origin - account "
            "data, API output, CSRF tokens - with the victim's cookies attached."
        ),
        remediation=(
            "Replace reflection with an exact-match allowlist of trusted origins. "
            "Never combine a wildcard or reflected origin with "
            "`Access-Control-Allow-Credentials: true`. Derive the value from "
            "server-side config, never from the request."
        ),
        cwe=("CWE-942", "CWE-346"),
        owasp=("A01:2021", "A05:2021"),
        tags=("cors", "misconfig"),
        # 1 baseline + 4 origin variants, on the root plus up to two discovered
        # API paths: 15 requests when the crawl found APIs, 5 when it did not.
        # Measured: one baseline plus four origin variants. It declared 15, which
        # both over-reserved and pushed the check to the end of the lane (target
        # checks run cheapest first), so on a small request budget it never ran.
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if ctx.budget_left < 2:
            return []

        host = subject.host
        marker = ctx.fresh_token("x")
        variants: dict[str, str] = {
            "foreign-origin": f"https://{marker}.example.invalid",
            "suffix-origin": f"https://{host}.{marker}.example.invalid",
            "prefix-origin": f"https://{marker}{host}",
            "null-origin": "null",
        }

        # CORS misconfiguration lives on the API, not on the home page. Probe the
        # root (cheap, catches the "every response reflects Origin" case) and the
        # API paths the crawl discovered, oldest rule first.
        probe_urls = [subject.root]
        for path in list(ctx.scratch_get("endpoints.api", ()) or ())[:2]:
            candidate = subject.origin + path if path.startswith("/") else path
            if candidate not in probe_urls:
                probe_urls.append(candidate)

        findings: list[Finding] = []
        for probe_url in probe_urls:
            findings.extend(await self._probe(ctx, subject, probe_url, variants))
        return findings

    async def _probe(
        self, ctx: CheckContext, subject: Target, probe_url: str,
        variants: dict[str, str],
    ) -> list[Finding]:
        baseline = await ctx.get(probe_url, headers={"Origin": subject.origin}, cache=False)
        base_acao = (baseline.header("access-control-allow-origin") if baseline else "").strip()

        findings: list[Finding] = []
        for label, origin in variants.items():
            snap = await ctx.get(probe_url, headers={"Origin": origin}, cache=False)
            if snap is None or snap.error:
                continue
            acao = snap.header("access-control-allow-origin").strip()
            acac = snap.header("access-control-allow-credentials").strip().lower()
            creds = acac == "true"
            if not acao:
                continue
            _reuse_response(ctx, probe_url, snap)
            reflected = acao == origin
            wildcard = acao == "*"
            if not (reflected or wildcard):
                continue
            if wildcard and not creds:
                continue          # deliberate public resource
            if not creds and not reflected:
                continue          # reflection without creds is LOW at best; covered below

            severity = Severity.MEDIUM if creds else Severity.LOW
            confidence = (
                Confidence.CONFIRMED if (reflected and creds)
                else Confidence.FIRM if reflected
                else Confidence.TENTATIVE
            )
            findings.append(self.finding(
                url=probe_url,
                summary=(
                    f"Origin {origin!r} ({label}) was answered with "
                    f"Access-Control-Allow-Origin: {acao}"
                    + (", Access-Control-Allow-Credentials: true" if creds else "")
                    + "."
                ),
                severity=severity,
                confidence=confidence,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=snap.render_response(500),
                    matched=tuple(v for v in (
                        f"access-control-allow-origin: {acao}",
                        f"access-control-allow-credentials: {acac}" if acac else "",
                    ) if v),
                    note=(
                        f"Variant: {label}. Baseline ACAO with the site's own Origin: "
                        f"{base_acao or '(absent)'}."
                    ),
                ),
                slot=f"cors-{label}",
                title=(
                    "CORS reflects arbitrary origin with credentials"
                    if (creds and reflected)
                    else f"CORS trusts an untrusted origin pattern ({label})"
                ),
                detail=(
                    "With credentials enabled, `fetch(url, {credentials:'include'})` "
                    "from the attacker page returns the full authenticated body."
                    if creds else
                    "A permissive Access-Control-Allow-Origin lets attacker script "
                    "read non-credentialed responses; combined with any "
                    "token-in-response flow this becomes account takeover."
                ),
            ))
        return findings


@register
class CorsPreflightCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-COR-002",
        name="CORS preflight is over-permissive",
        severity=Severity.LOW,
        summary=(
            "The preflight response either advertises state-changing methods, echoes "
            "arbitrary requested headers back verbatim, or keeps a preflight cache "
            "alive for an unreasonable time - all of which widen the gate well past "
            "what the API needs."
        ),
        remediation=(
            "Enumerate only the methods and headers the endpoint consumes. Do not "
            "echo `Access-Control-Request-Headers` verbatim. Keep "
            "`Access-Control-Max-Age` at a few minutes while iterating."
        ),
        cwe=("CWE-942",),
        owasp=("A05:2021",),
        tags=("cors", "misconfig"),
        cost=1,
    )

    _RISKY = {"put", "delete", "patch", "trace", "connect"}

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        origin = f"https://{ctx.fresh_token('p')}.example.invalid"
        requested = "content-type, authorization, x-custom-probe"
        snap = await ctx.request(
            "OPTIONS",
            subject.root,
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": requested,
            },
            cache=False,
        )
        if snap is None or snap.error:
            return []

        problems: list[str] = []
        allowed_methods = snap.header("access-control-allow-methods")
        if allowed_methods:
            verbs = {v.strip().lower() for v in allowed_methods.split(",") if v.strip()}
            risky = sorted(verbs & self._RISKY)
            if risky:
                problems.append("methods advertise " + ", ".join(risky).upper())

        allowed_headers = snap.header("access-control-allow-headers").lower()
        if allowed_headers:
            if "*" in allowed_headers:
                problems.append("Access-Control-Allow-Headers is a wildcard")
            elif all(h.strip().lower() in allowed_headers
                     for h in requested.split(",")):
                problems.append("Access-Control-Allow-Headers echoes the request verbatim")

        max_age = snap.header("access-control-max-age")
        if max_age.isdigit() and int(max_age) > 86_400:
            problems.append(f"Access-Control-Max-Age is {max_age}s (> 24h)")

        if not problems:
            return []
        return [self.finding(
            url=subject.root,
            summary="Preflight widens the CORS gate: " + "; ".join(problems) + ".",
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(600),
                matched=tuple(problems),
            ),
            slot="cors-preflight",
            detail="\n".join(f"- {p}" for p in problems),
        )]
