"""Cross-identity access (A2, LH-IDR-001).

Two identities fetch the same URL. If both get 200 and the bytes match, then the
second identity is reading the first one record - provided the bytes are not the
same thing an anonymous visitor would get (that would be an unauthenticated page,
which LH-AUT-001 already covers).

Deliberately narrow:

* only GET, never a write;
* only listed resources (auth.idor_paths / protected_paths) and their numeric
  neighbours (``/orders/1`` -> ``/orders/2``), never a broad crawl;
* at most twelve URLs, so the cost stays predictable;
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
MAX_URLS = 12

#: how far a numeric id is nudged to find a sibling object
SIBLING_STEP = 2


def _digest(snapshot) -> str:
    return hashlib.sha1(snapshot.body or b"").hexdigest()


def control_url(url: str) -> str:
    """The same URL with every numeric id set to an id no record should have."""
    from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

    parts = urlsplit(url)
    segments = [("999999" if segment.isdigit() else segment)
                for segment in parts.path.split("/")]
    query = parts.query
    if query:
        pairs = [(key, "999999" if value.isdigit() else value)
                 for key, value in parse_qsl(query, keep_blank_values=True)]
        query = urlencode(pairs)
    return urlunsplit((parts.scheme, parts.netloc, "/".join(segments), query, ""))


def sibling_urls(url: str, limit: int = SIBLING_STEP) -> list[str]:
    """The same URL with a numeric id segment or query value moved by ±1..limit.

    An application that authorises the first record but forgets the check on the
    next one is common; the operator only lists one URL, so probing its numeric
    neighbours is how the missing check gets found.
    """
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(url)
    out: list[str] = []
    segments = parts.path.split("/")
    for index, segment in enumerate(segments):
        if not segment.isdigit():
            continue
        value = int(segment)
        for delta in range(-limit, limit + 1):
            if delta == 0:
                continue
            candidate = value + delta
            if candidate <= 0:
                continue
            changed = list(segments)
            changed[index] = str(candidate)
            out.append(urlunsplit((parts.scheme, parts.netloc, "/".join(changed),
                                   parts.query, "")))
    if parts.query:
        from urllib.parse import parse_qsl, urlencode

        pairs = parse_qsl(parts.query, keep_blank_values=True)
        for index, (key, value) in enumerate(pairs):
            if not value.isdigit():
                continue
            number = int(value)
            for delta in range(-limit, limit + 1):
                if delta == 0:
                    continue
                candidate = number + delta
                if candidate <= 0:
                    continue
                changed = list(pairs)
                changed[index] = (key, str(candidate))
                out.append(urlunsplit((parts.scheme, parts.netloc, parts.path,
                                       urlencode(changed), "")))
    return list(dict.fromkeys(item for item in out if item != url))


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
        cost=8,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        people = identities.from_config(ctx.config)
        if len(people) < 2:
            return []
        derived = ctx.scratch_get("endpoints.idor", ()) or ()
        listed = identities.resources(ctx.config, subject, extra=derived)
        if not listed:
            return []
        # Expand each listed resource with its numeric neighbours, then cap. The
        # listed URL always comes first, so a tight budget never drops it.
        candidates: list[tuple[str, str]] = []
        seen: set[str] = set()
        for source in listed:
            for candidate in (source, *sibling_urls(source)):
                if candidate not in seen:
                    seen.add(candidate)
                    candidates.append((candidate, source))
        candidates = candidates[:MAX_URLS]

        first, second = people[0], people[1]
        out: list[Finding] = []
        for url, source in candidates:
            one = await ctx.get(url, headers=first.as_headers(), cache=False)
            two = await ctx.get(url, headers=second.as_headers(), cache=False)
            if one is None or two is None or one.error or two.error:
                continue
            if not (200 <= one.status < 300 and 200 <= two.status < 300):
                continue
            if _digest(one) != _digest(two):
                continue                      # two owners, two records: correct

            if url != source:
                # A derived neighbour must look like a record, not like the generic
                # "not found" page a numeric id can return. Compare with a control
                # id that cannot exist; identical bytes mean there is nothing here.
                control = await ctx.get(control_url(source),
                                        headers=first.as_headers(), cache=False)
                if (control is not None and not control.error
                        and 200 <= control.status < 300
                        and _digest(control) == _digest(one)):
                    continue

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


__all__ = ["CrossIdentityAccessCheck", "MAX_URLS", "control_url", "sibling_urls"]