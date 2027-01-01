"""Cross-identity access (A2, LH-IDR-001).

Two identities fetch the same URL. If both get 200 and the bytes match, then the
second identity is reading the first one record - provided the bytes are not the
same thing an anonymous visitor would get (that would be an unauthenticated page,
which LH-AUT-001 already covers).

Deliberately narrow:

* only GET, never a write;
* only listed resources (auth.idor_paths / protected_paths), never guessed;
* at most eight URLs, so the cost stays predictable;
* a diff in bytes is a pass, not a failure - two owners seeing different records
  is exactly what a correct application looks like.
"""

from __future__ import annotations

import hashlib
from typing import Iterable

from lowhunt import identities
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

#: hard ceiling on URLs compared, so one scan cannot turn into a crawler
MAX_URLS = 8


def _digest(snapshot) -> str:
    return hashlib.sha1(snapshot.body or b"").hexdigest()


@register
class CrossIdentityAccessCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-IDR-001",
        name="One identity can read the record of another",
        severity=Severity.HIGH,
        summary=(
            "Two configured identities receive byte-identical responses for a resource "
            "that an anonymous client cannot read. The authorisation check compares the "
            "record owner with the session, and for at least one of these paths it does "
            "not."
        ),
        remediation=(
            "Authorise per object, not per route: load the record, compare its owner "
            "with the session subject, and return 404 (not 403) on mismatch."
        ),
        cwe=("CWE-639", "CWE-284"),
        owasp=("A01:2021",),
        tags=("auth", "idor", "access-control"),
        cost=4,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        people = identities.from_config(ctx.config)
        if len(people) < 2:
            return []
        derived = ctx.scratch_get("endpoints.idor", ()) or ()
        urls = identities.resources(ctx.config, subject, extra=derived)[:MAX_URLS]
        if not urls:
            return []

        first, second = people[0], people[1]
        out: list[Finding] = []
        for url in urls:
            one = await ctx.get(url, headers=first.as_headers(), cache=False)
            two = await ctx.get(url, headers=second.as_headers(), cache=False)
            if one is None or two is None or one.error or two.error:
                continue
            if not (200 <= one.status < 300 and 200 <= two.status < 300):
                continue
            if _digest(one) != _digest(two):
                continue                      # two owners, two records: correct

            guest = await ctx.get(url, cache=False)
            if (guest is not None and not guest.error and 200 <= guest.status < 300
                    and _digest(guest) == _digest(one)):
                continue                      # anonymous reads it too: not IDOR

            out.append(self.finding(
                url=url,
                summary=(
                    f"{first.name} and {second.name} both receive the same bytes for "
                    f"{url}, while an anonymous request gets a different answer. "
                    "The response is not scoped to the session that asked for it."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=one.request.render(),
                    response=(one.body or b"")[:240].decode("utf-8", "replace"),
                    matched=(_digest(one)[:16],),
                    note="identical bytes for " + first.name + " and " + second.name,
                ),
                slot="idor:" + url,
                title="Cross-identity access to " + url,
            ))
        return out


__all__ = ["CrossIdentityAccessCheck", "MAX_URLS"]