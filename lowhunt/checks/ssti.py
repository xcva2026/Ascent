"""Template injection (SSTI) with arithmetic proof.

A reflected string says nothing; a reflected arithmetic result says the template
engine evaluated it. Each payload carries a short token so the echo and the
result travel together:

    payload:  lh7f3a{{7*7}}
    hit:      lh7f3a49

The token is generated per run, so a page that merely contains the literal text
"49" cannot produce a finding.

Covers Jinja2/Twig/Smarty ({{ }}), JSP EL (${ }), Ruby ERB (<%= %>) and
Thymeleaf-style (#{ }); false positives require the server to return the exact
token+result pair, which is a deliberate computation, not a coincidence.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import baseline_text, budget_for, injectable, page_budget, quote_of
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import with_params, with_raw_params

PAYLOADS: tuple[tuple[str, str, str], ...] = (
    ("jinja", "{{7*7}}", "49"),
    ("jinja-string", "{{7*'7'}}", "7777777"),
    ("jsp-el", chr(36) + "{7*7}", "49"),
    ("erb", "<%= 7*7 %>", "49"),
    ("thymeleaf", "#{7*7}", "49"),
)


@register
class TemplateInjectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SST-001",
        name="Server-side template injection",
        severity=Severity.HIGH,
        summary=(
            "A request parameter is rendered by a server-side template engine. The "
            "probe sends an arithmetic expression wrapped in engine delimiters and "
            "gets the evaluated result back, which proves the input is compiled as a "
            "template rather than printed. SSTI is generally a direct path to remote "
            "code execution."
        ),
        remediation=(
            "Never build templates from user input. Pass values as data (context "
            "variables) to a fixed template, and run the engine with a sandbox and "
            "the narrowest possible object exposure."
        ),
        cwe=("CWE-1336", "CWE-94"),
        owasp=("A03:2021",),
        tags=("ssti", "injection", "rce"),
        cost=5,
    )

    def _directed(self, ctx, subject) -> tuple[tuple[str, str, str], ...]:
        """Payloads this stack is worth: the same table, ordered and filtered."""
        from lowhunt.fingerprint import profile as tech_profile
        from lowhunt.payloads import for_tech

        try:
            names = tech_profile(subject.snapshot, subject.snapshot.text(200_000)).names
        except Exception:  # noqa: S110 - no fingerprint means "no opinion"
            names = ()
        chosen = for_tech(names, family="ssti")
        if not chosen:
            return PAYLOADS
        return tuple((item.label, item.expression, item.marker) for item in chosen)

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        base = baseline_text(subject.snapshot)
        # Per page, under a ceiling - the same shape sqli and lfi use. One counter
        # per target was spent by whichever pages the crawl reached first, so the
        # page carrying the bug was often never probed at all.
        budget = page_budget(ctx, "ssti", subject.url, 4)
        token = ctx.fresh_token("sst")
        table = PAYLOADS
        if getattr(ctx.config, "ai_payloads", False):
            table = self._directed(ctx, subject)
        for name in names:
            for engine, expression, expected in table:
                if not budget.take():
                    return []
                payload = token + expression
                # Raw delimiters: {{7*7}} must arrive as written, not %7B%7B7%2A7%7D%7D.
                snap = await ctx.get(with_raw_params(subject.url, {name: payload}), cache=False)
                body = baseline_text(snap)
                if not body:
                    continue
                marker = token + expected
                if marker not in body:
                    continue
                if base and marker in base:
                    continue
                return [self.finding(
                    url=subject.url,
                    summary=(
                        "Parameter " + name + " evaluated " + expression + " to "
                        + expected + " (" + engine + "). The input is compiled as a "
                        "template, not printed."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, marker) or marker,
                        matched=(payload, marker),
                        note=engine + " delimiter evaluated arial: " + expression + " -> " + expected,
                    ),
                    slot="ssti:" + name,
                    title="Server-side template injection in " + name,
                )]
        return []




@register
class TemplateConfigLeakCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SST-002",
        name="Template can read the application config",
        severity=Severity.HIGH,
        summary=(
            "The template engine evaluates a request parameter far enough to expose "
            "its configuration object (Flask/Jinja: {{config}}). Configuration "
            "objects carry SECRET_KEY, database URLs and third-party keys, so this is "
            "a direct secret disclosure and a strong signal that the engine is "
            "unsandboxed."
        ),
        remediation=(
            "Never render user input as a template. Pass it as data, and run the "
            "engine with a sandbox; rotate SECRET_KEY and any credential the "
            "configuration exposed."
        ),
        cwe=("CWE-1336", "CWE-200"),
        owasp=("A03:2021", "A05:2021"),
        tags=("ssti", "injection", "secrets"),
        cost=4,
    )

    MARKERS = ("SECRET_KEY", "SQLALCHEMY_DATABASE_URI", "<Config", "Config {")

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        base = baseline_text(subject.snapshot)
        # Same fix as SST-001, and the same reason: a per-target counter is spent in
        # crawl order. Its own family key keeps it from competing with SST-001.
        budget = page_budget(ctx, "ssti-config", subject.url, 2)
        for name in names:
            if not budget.take():
                return []
            snap = await ctx.get(with_params(subject.url, {name: "{{config}}"}), cache=False)
            body = baseline_text(snap)
            if not body:
                continue
            hits = [marker for marker in self.MARKERS if marker in body]
            if len(hits) < 2:
                continue
            if any(marker in base for marker in hits):
                continue
            return [self.finding(
                url=subject.url,
                summary=(
                    "The parameter is rendered as a template: {{config}} returned "
                    "configuration keys (" + ", ".join(hits[:2]) + ")."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=quote_of(body, hits[0]) or hits[0],
                    matched=tuple(hits[:3]),
                    note="two or more config markers, none present in the baseline",
                ),
                slot="ssti-config:" + name,
                title="Template config disclosure in " + name,
            )]
        return []


__all__ = ["TemplateConfigLeakCheck", "TemplateInjectionCheck"]
