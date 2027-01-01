"""Shared plumbing for active injection probes.

Every check in this group sends a payload at a parameter and then has to answer
one question: did the *server* react, or did the page just echo my string back?
The helpers here keep that answer honest:

* a baseline is always captured first, and a signature that already exists in
  the baseline is worthless;
* payloads carry a per-run token so a reflection can be separated from a real
  parser error;
* a ProbeBudget sits in ctx.scratch so a site with 300 parameterised URLs cannot
  turn one check into ten thousand requests.

Nothing here mutates state. The probes read, compare, and stop - which is what
keeps a high-severity check shippable in a tool people point at their own sites.
"""

from __future__ import annotations

import json

import difflib
import re
from dataclasses import dataclass
from typing import Iterable, Sequence

from lowhunt.bodydiff import same
from lowhunt.models import Observation
from lowhunt.snapshot import Snapshot
from lowhunt.utils import param_names, with_params

#: parameters that are never worth injecting: cache busters and campaign tags
NOISE = re.compile(
    r"^(utm_|gclid|fbclid|msclkid|mc_|_ga|_gl|ref|referrer|source|campaign|"
    r"cache|v|ver|version|t|ts|timestamp|nocache|rand|rnd|_)$",
    re.I,
)

#: parameters that look like they carry a URL, so SSRF is plausible
URLISH_NAME = re.compile(
    r"(url|uri|link|href|src|dest|destin|target|redirect|next|return|continue|"
    r"fetch|load|open|proxy|image|img|file|path|host|domain|webhook|callback|"
    r"site|feed|api|endpoint|goto|out|to)$",
    re.I,
)

def _kb_signatures(group: str) -> tuple[tuple[str, str], ...]:
    """Signatures from the knowledge base, flattened to (label, pattern).

    The KB carries 10 DBMS families; the constants below carry the six that were
    here before. Both are used: the KB first because its patterns are more
    specific, the constants second so a checkout without generated data still
    detects the common engines.
    """
    try:
        from lowhunt import kb
        block = (kb.load("errors", default={}) or {}).get(group) or {}
    except Exception:
        return ()
    out: list[tuple[str, str]] = []
    for label, patterns in block.items():
        if isinstance(patterns, str):
            out.append((str(label), patterns))
            continue
        if isinstance(patterns, list):
            for pattern in patterns:
                text = str(pattern).strip()
                if text:
                    out.append((str(label), text))
    return tuple(out)


def _merged(kb_group: str, fallback: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    """KB rows first, then the built-in rows, without duplicates."""
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for row in _kb_signatures(kb_group) + fallback:
        if row in seen:
            continue
        seen.add(row)
        out.append(row)
    return tuple(out)


#: parameters that look like they reach a file system call
PATHISH_NAME = re.compile(
    r"(file|path|page|include|require|doc|document|template|view|dir|folder|load|read)",
    re.I,
)

_SQL_ERRORS_BUILTIN: tuple[tuple[str, str], ...] = (
    ("MySQL", r"SQL syntax.*MySQL|Warning.*mysqli?_|MySqlException|"
              r"check the manual that corresponds to your (MySQL|MariaDB)"),
    ("PostgreSQL", r"PostgreSQL.*ERROR|pg_query\(\)|unterminated quoted string at or near|"
                   r"ERROR:\s+syntax error at or near"),
    ("Microsoft SQL Server", r"Microsoft OLE DB Provider for SQL Server|"
              r"Unclosed quotation mark after the character string|SqlException|"
              r"Incorrect syntax near"),
    ("Oracle", r"ORA-\d{5}|Oracle error|quoted string not properly terminated"),
    ("SQLite", r"SQLite/JDBCDriver|SQLite.Exception|"
               r"sqlite3\.(OperationalError|ProgrammingError)|no such column"),
    ("Generic", r"SQLSTATE\[|ODBC SQL Server Driver|JDBC SQLException|syntax error at line \d+"),
)

_LFI_SIGNATURES_BUILTIN: tuple[tuple[str, str], ...] = (
    ("passwd", r"root:[x*]?:0:0:"),
    ("shadow", r"root:\$\d\$"),
    ("win.ini", r"\[fonts\]|\[extensions\]|for 16-bit app support"),
    ("hosts", r"localhost\s+localhost|127\.0\.0\.1\s+localhost"),
)


def baseline_text(snapshot: Snapshot | None, limit: int = 200_000) -> str:
    if snapshot is None or snapshot.error or not snapshot.is_text:
        return ""
    return snapshot.text(limit)


@dataclass(frozen=True, slots=True)
class Slot:
    """One place a payload can go, and how to put it there.

    Injection checks used to read the query string and nothing else, which meant a
    POST form and a JSON API were invisible no matter how many checks existed. A
    slot carries the location, the field name, and enough of the surrounding
    request to rebuild it with one value replaced.
    """

    location: str                       # query | form | json
    name: str
    method: str = "GET"
    url: str = ""
    #: other parameters the request already carries, so the rebuilt request is
    #: still valid: a form that needs a csrf token or a page id keeps them.
    fields: tuple[tuple[str, str], ...] = ()
    content_type: str = ""

    @property
    def key(self) -> str:
        return self.location + ":" + self.name


def _form_fields(form) -> tuple[tuple[str, str], ...]:
    """Existing field values, so a rebuilt form is still acceptable to the server."""
    out: list[tuple[str, str]] = []
    for field in getattr(form, "fields", ()) or ():
        name = getattr(field, "name", "")
        if not name:
            continue
        value = getattr(field, "value", "") or ""
        out.append((str(name), str(value)))
    return tuple(out)


def slots(observation: Observation, *, max_params: int = 3,
          allow_forms: bool = True) -> list[Slot]:
    """Every place on this page a payload can be delivered to.

    Query parameters first (they are the cheapest and the most common), then POST
    forms. A form whose fields include a password is skipped: probing the login
    form with a payload is how an account gets locked out, and the reflection it
    might find is worth less than that.
    """
    out: list[Slot] = []
    seen: set[str] = set()
    for name in injectable(observation, max_params=max_params):
        slot = Slot(location="query", name=name, method="GET", url=observation.url)
        if slot.key not in seen:
            seen.add(slot.key)
            out.append(slot)
    if not allow_forms:
        return out
    budget = max_params
    for form in getattr(observation, "forms", ()) or ():
        action = getattr(form, "action", "") or observation.url
        method = (getattr(form, "method", "get") or "get").upper()
        if method != "POST":
            continue
        fields = _form_fields(form)
        names = [n for n, _ in fields]
        if any("pass" in n.lower() for n in names):
            continue
        for name in names[:budget]:
            slot = Slot(location="form", name=name, method="POST", url=action,
                        fields=fields, content_type="application/x-www-form-urlencoded")
            if slot.key not in seen:
                seen.add(slot.key)
                out.append(slot)
    return out


def json_slot(url: str, name: str, fields: tuple[tuple[str, str], ...] = ()) -> Slot:
    """A JSON body slot, for a caller that already knows the endpoint shape."""
    return Slot(location="json", name=name, method="POST", url=url,
                fields=fields, content_type="application/json")


def deliver(slot: Slot, payload: str, base_url: str = "") -> tuple[str, dict]:
    """URL and kwargs that put payload into this slot.

    A query slot rewrites the URL instead of passing params=, because that keeps
    the request identical to what the report shows and works with any transport.
    Body slots return kwargs for the transport to encode.
    """
    url = slot.url or base_url
    if slot.location == "query":
        return with_params(url, {slot.name: payload}), {}
    return url, build(slot, payload)


def build(slot: Slot, payload: str) -> dict:
    """kwargs for Transport.request that deliver payload into this slot."""
    if slot.location == "query":
        return {"params": {slot.name: payload}}
    if slot.location == "form":
        data = {name: value for name, value in slot.fields}
        data[slot.name] = payload
        return {"data": data, "headers": {"Content-Type": slot.content_type}}
    if slot.location == "json":
        body = {name: value for name, value in slot.fields}
        body[slot.name] = payload
        return {
            "data": json.dumps(body, ensure_ascii=False),
            "headers": {"Content-Type": slot.content_type},
        }
    raise ValueError("unknown slot location: " + slot.location)


def injectable(observation: Observation, *, max_params: int = 3) -> list[str]:
    names = [name for name in param_names(observation.url) if not NOISE.search(name)]
    return names[:max_params]


def looks_urlish(name: str, value: str) -> bool:
    return bool(URLISH_NAME.search(name)) or value.startswith(("http://", "https://", "/"))


@dataclass(slots=True)
class ProbeBudget:
    """Per-target cap on how many parameter probes a single check may send."""

    limit: int
    used: int = 0

    def take(self) -> bool:
        if self.used >= self.limit:
            return False
        self.used += 1
        return True


def budget_for(ctx, key: str, limit: int) -> ProbeBudget:
    """One budget per target, created lazily by the context's compute-once slot."""
    return ctx.scratch(key, lambda: ProbeBudget(limit))


def page_budget(
    ctx, family: str, url: str, limit: int = 2, *, pages: int | None = None
) -> ProbeBudget:
    """A budget slot per page, under a per-target ceiling.

    One counter per check per target was consumed by whichever pages the crawl
    reached first, so the page that actually carried the bug was often never
    probed. One slot per page fixes that; the ceiling keeps the request count
    bounded no matter how many pages exist.
    """
    # The ceiling must never be smaller than the crawl's own page budget: a page
    # the crawler already paid for, refused a probe because an unrelated page came
    # first, is a silent gap in the report. It stays bounded by max_pages.
    ceiling = pages if pages is not None else max(
        12, int(getattr(ctx.config, "max_pages", 12) or 12))
    if not ctx.claim(family + ".pages", ceiling):
        # Say it out loud once. Silently probing only the first N pages is the
        # difference between "no injection found" and "half the site was never
        # looked at", and only one of those is honest in a report.
        from lowhunt.utils import LOG

        LOG.info("%s: page ceiling (%d) reached, later pages are not probed",
                 family, ceiling)
        return ProbeBudget(0)
    return budget_for(ctx, family + ".budget:" + url, limit)


def ratio(left: str, right: str, window: int = 2000) -> float:
    """Similarity of two response bodies, sampled instead of truncated.

    Truncating at the first N characters compares headers and shared chrome and
    calls two different pages identical. Sampling three windows (head, middle,
    tail) costs the same and fails in the safe direction: a page that only shares
    its header no longer scores 1.0.
    """
    if not left or not right:
        return 0.0
    if left == right:
        return 1.0
    if abs(len(left) - len(right)) > max(len(left), len(right)) * 0.4:
        return 0.0

    def sample(text: str) -> str:
        if len(text) <= window * 3:
            return text
        middle = len(text) // 2 - window // 2
        return text[:window] + text[middle:middle + window] + text[-window:]

    return difflib.SequenceMatcher(None, sample(left), sample(right)).ratio()


def find_signature(body: str, table: Sequence[tuple[str, str]]) -> tuple[str, str] | None:
    for label, pattern in table:
        match = re.search(pattern, body, re.I)
        if match:
            return label, match.group(0)[:120]
    return None


def differs_from_baseline(baseline: str, candidate: str) -> bool:
    """True when a response differs from the baseline beyond per-request noise.

    This used to be a character-ratio floor, which answered the wrong question:
    a nonce made an identical page look different, and a one-word change made a
    different page look identical. The structural comparison decides on the
    surviving differences instead of on their size.
    """
    if not candidate:
        return False
    return not same(baseline, candidate)


def quote_of(text: str, needle: str, width: int = 140) -> str:
    index = text.find(needle)
    if index < 0:
        return ""
    start = max(0, index - width)
    return " ".join(text[start:index + len(needle) + width].split())


def payloads_for(value: str) -> Iterable[str]:
    """Baseline-preserving quote payloads: append, never replace."""
    yield value + "'"
    yield value + chr(34)


#: Effective tables: knowledge base first, built-ins second.
SQL_ERRORS: tuple[tuple[str, str], ...] = _merged("sql", _SQL_ERRORS_BUILTIN)
LFI_SIGNATURES: tuple[tuple[str, str], ...] = _merged("lfi", _LFI_SIGNATURES_BUILTIN)


__all__ = [
    "LFI_SIGNATURES",
    "Slot", "build", "deliver", "json_slot", "slots",
    "NOISE",
    "PATHISH_NAME",
    "ProbeBudget",
    "SQL_ERRORS",
    "URLISH_NAME",
    "baseline_text",
    "budget_for",
    "differs_from_baseline",
    "find_signature",
    "injectable",
    "looks_urlish",
    "payloads_for",
    "quote_of",
    "ratio",
]
