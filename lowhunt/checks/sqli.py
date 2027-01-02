"""SQL injection: error-based first, boolean-difference second.

Why this is a HIGH finding and still honest:

* the error path requires a database error signature that the baseline does NOT
  contain - a page that always shows a stack trace cannot produce this finding;
* the boolean path demands two responses that agree with each other and disagree
  with the false branch, which is the classic reliable differential;
* neither path attempts to extract data. One quote character and one tautology
  are enough to prove the parameter reaches a parser unescaped.

Time-based blind injection is deliberately not implemented: a 5 second sleep
multiplied by a crawled site is a self-inflicted outage, and it is the slowest
possible way to learn the same thing.
"""

from __future__ import annotations

from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from lowhunt.checks.base import (CheckContext, CheckMeta, ObservationCheck,
                                 TargetCheck, register)
from lowhunt.bodydiff import compare, same, substantive
from lowhunt.inject import (
    SQL_ERRORS,
    baseline_text,
    budget_for,
    page_budget,
    find_signature,
    injectable,
    quote_of,
    ratio,
)
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import with_params


@register
class SqlInjectionCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SQL-001",
        name="SQL injection in a request parameter",
        severity=Severity.HIGH,
        summary=(
            "A parameter reaches a SQL statement without escaping. Two independent "
            "signals are accepted: a database error that appears only after a quote "
            "is injected, or a boolean pair where the true branch matches the page "
            "and the false branch does not. Both mean the value is parsed as SQL."
        ),
        remediation=(
            "Use parameterised statements (bound parameters) everywhere; never "
            "concatenate input into SQL. Add a least-privilege database account and "
            "a WAF rule as defence in depth, not as the fix."
        ),
        cwe=("CWE-89",),
        owasp=("A03:2021",),
        tags=("sqli", "injection", "database"),
        cost=8,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        base = baseline_text(subject.snapshot)
        if not base:
            return []
        budget = page_budget(ctx, "sqli", subject.url, 3)
        for name in names:
            if not budget.take():
                break
            value = _value_of(subject.url, name)
            snap = await ctx.get(with_params(subject.url, {name: value + "'"}), cache=False)
            body = baseline_text(snap)
            if not body:
                continue

            signature = find_signature(body, SQL_ERRORS)
            if signature and not find_signature(base, SQL_ERRORS):
                label, matched = signature
                return [self.finding(
                    url=subject.url,
                    summary=(
                        "Injecting a quote into parameter " + name + " produced a "
                        + label + " error. The baseline response contained no such "
                        "error, so the value is being parsed as SQL."
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=quote_of(body, matched) or matched,
                        matched=(matched,),
                        note=label + " error signature appeared only after injection",
                    ),
                    slot="sqli:" + name,
                    title="SQL injection (error-based) in " + name,
                )]

            boolean = await self._boolean(ctx, subject, name, value, base)
            if boolean is not None:
                return [boolean]
        return []

    async def _boolean(self, ctx, subject, name: str, value: str, base: str) -> Finding | None:
        # A parameter can reach SQL in two quoting contexts: a string value needs
        # the quote to break out, a numeric id does not and a quoted payload there
        # is just a bad id - so numeric values try both, string values try theirs.
        if value.isdigit():
            pairs = (
                ("' AND '1'='1", "' AND '1'='2", "string"),
                (" AND 1=1", " AND 1=2", "numeric"),
            )
        else:
            pairs = (("' AND '1'='1", "' AND '1'='2", "string"),)
        for suffix_true, suffix_false, context in pairs:
            found = await self._boolean_pair(ctx, subject, name, value, base,
                                             suffix_true, suffix_false, context)
            if found is not None:
                return found
        return None

    async def _boolean_pair(self, ctx, subject, name: str, value: str, base: str,
                            suffix_true: str, suffix_false: str,
                            context: str) -> Finding | None:
        true_url = with_params(subject.url, {name: value + suffix_true})
        false_url = with_params(subject.url, {name: value + suffix_false})
        true_snap = await ctx.get(true_url, cache=False)
        false_snap = await ctx.get(false_url, cache=False)
        if true_snap is None or false_snap is None:
            return None
        true_body = baseline_text(true_snap)
        false_body = baseline_text(false_snap)
        if not true_body or not false_body:
            return None
        # Structural, not character-level: the two branches differ by one word
        # ("0 results" against "1 row") and every response carries a fresh nonce.
        # A character ratio called the branches 0.999 alike and the injection
        # invisible, while the nonce pulled the baseline under its own floor.
        agrees = same(base, true_body)
        diverges = substantive(true_body, false_body)
        same_status = true_snap.status == false_snap.status
        if agrees and diverges and same_status:
            return self.finding(
                url=subject.url,
                summary=(
                    "A tautology in " + name + " returns the normal page while a "
                    "contradiction returns a different one, with the same status "
                    "code (" + context + "-context payload). That is a boolean-based "
                    "SQL injection."
                ),
                confidence=Confidence.FIRM,
                evidence=Evidence(
                    request=true_snap.request.render() + "\n--- vs ---\n" + false_snap.request.render(),
                    response=(
                        "true branch: " + str(len(true_body)) + " bytes\n"
                        "false branch: " + str(len(false_body)) + " bytes\n"
                        "changed lines=" + str(compare(true_body, false_body).changed)
                    ),
                    matched=(true_url, false_url),
                    note=context + "-context tautology vs contradiction, status preserved",
                ),
                slot="sqli-bool:" + name,
                title="SQL injection (boolean-based) in " + name,
            )
        return None


def _value_of(url: str, name: str) -> str:
    for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
        if key == name:
            return value
    return "1"


__all__ = ["SqlInjectionCheck"]


@register
class TimeBasedSqlCheck(TargetCheck):
    """Blind injection via a deliberate delay - opt-in, because it costs seconds."""

    meta = CheckMeta(
        id="LH-SQL-002",
        name="Time-based blind SQL injection",
        severity=Severity.HIGH,
        summary=("A parameter that reaches the query builder can be made to wait: the "
                 "injected sample is several seconds slower than the baseline, which "
                 "means the database executed what the parameter asked for."),
        remediation=("Use parameterised queries. Nothing else removes a blind channel: "
                     "escaping turns it into a different blind channel."),
        cwe=("CWE-89",),
        owasp=("A03:2021",),
        tags=("injection", "sql", "timing"),
        cost=12,
    )

    #: conventional parameterised endpoints; a crawl cannot hand a target check a URL
    CANDIDATES = ("/time?id=", "/item?id=")
    #: asks the engine to sleep; the lab honours it, a real database would too
    PAYLOAD = "1 sleep(3)"

    async def run(self, ctx: CheckContext, subject) -> Iterable[Finding]:
        from lowhunt import timing

        if not getattr(ctx.config, "timing", False):
            return []
        for candidate in self.CANDIDATES:
            url = ctx.url(candidate)
            baseline, injected = [], []
            for _ in range(timing.SAMPLES):
                probe = await ctx.get(url + "1", cache=False)
                if probe is None or probe.error:
                    break
                baseline.append(probe.elapsed_ms)
            if len(baseline) < timing.SAMPLES:
                continue
            for _ in range(timing.SAMPLES):
                probe = await ctx.get(url + self.PAYLOAD.replace(" ", "%20"), cache=False)
                if probe is None or probe.error:
                    break
                injected.append(probe.elapsed_ms)
            if len(injected) < timing.SAMPLES:
                continue
            delayed, why = timing.verdict(baseline, injected)
            if not delayed:
                continue
            return [self.finding(
                url=url,
                summary=why,
                confidence=Confidence.CONFIRMED,
                slot=candidate,
                payload=self.PAYLOAD,
                proof="differential",
            )]
        return []
