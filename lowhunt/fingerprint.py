"""Technology and edge fingerprinting from a single response.

Why a scanner needs this: every check that reports "missing header" is more
useful when the reader knows the stack, and a finding that is a framework default
(wordpress emits a lot of its own headers) is cheaper to triage when the report
names the framework.

The table is deliberately small and evidence-based: a signature fires only on a
header, cookie or generator marker that the product actually emits. Guessing from
a generic 200 page would make the inventory noise, and a noisy inventory is worse
than none.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

#: (label, kind, pattern) - kind is header name, cookie prefix, or body marker
_RULES: tuple[tuple[str, str, str], ...] = (
    ("nginx", "server", r"nginx"),
    ("Python", "server", r"python/"),
    ("Gunicorn", "server", r"gunicorn"),
    ("Apache", "server", r"apache"),
    ("IIS", "server", r"microsoft-iis"),
    ("Caddy", "server", r"caddy"),
    ("LiteSpeed", "server", r"litespeed"),
    ("Cloudflare", "header", r"cloudflare"),
    ("Akamai", "header", r"akamai"),
    ("Fastly", "header", r"fastly"),
    ("Varnish", "header", r"varnish"),
    ("AWS ALB", "header", r"awselb|elasticloadbalancing"),
    ("PHP", "x-powered-by", r"php"),
    ("ASP.NET", "x-powered-by", r"asp\.net"),
    ("Express", "x-powered-by", r"express"),
    ("WordPress", "cookie", r"wordpress_|wp-settings-"),
    ("WordPress", "body", r"<meta[^>]+generator[^>]+WordPress|<link[^>]+wp-content/"),
    ("Drupal", "body", r"<script[^>]+/sites/default/files/[^>]*drupal|<meta[^>]+generator[^>]+Drupal"),
    ("Joomla", "body", r"<script[^>]+/media/jui/|<meta[^>]+generator[^>]+Joomla"),
    ("Django", "cookie", r"csrftoken|django_language"),
    ("Werkzeug", "server", r"werkzeug"),
    ("Laravel", "cookie", r"laravel_session"),
    ("Rails", "cookie", r"_session_id|_rails"),
    ("Spring", "cookie", r"JSESSIONID"),
    ("Java", "cookie", r"jsessionid"),
    ("Next.js", "body", r"__NEXT_DATA__|<script[^>]+/_next/static/"),
    ("Nuxt", "body", r"__NUXT__|<script[^>]+/_nuxt/"),
    ("React", "body", r"data-reactroot|<script[^>]+react-dom[^>]*\.js"),
    ("Vue", "body", r"data-v-[0-9a-f]{8}|<script[^>]+vue(\.runtime)?[^>]*\.js"),
    ("Angular", "body", r"ng-version=|<script[^>]+angular[^>]*\.js"),
    ("jQuery", "body", r"<script[^>]+jquery[^>]*\.js"),
    ("Bootstrap", "body", r"<link[^>]+bootstrap[^>]*\.css"),
    ("Shopify", "header", r"shopify"),
    ("GraphQL", "body", r'"__schema"|graphql'),
)

_WAF_HEADERS = ("cf-ray", "x-sucuri-id", "x-akamai-transformed", "x-cdn", "x-cache",
                "x-fastly-request-id", "server-timing")


#: KB technology fingerprints are literal words, not regexes: the corpus marks a
#: product by a string that only that product emits. Matching them costs one
#: substring test per word, so it runs only on the first pages the engine profiles.
_KB_TECH: tuple[tuple[str, tuple[str, ...]], ...] = ()
_KB_WAF: dict = {}
_KB_LOADED = False


def _load_kb() -> None:
    """Read the knowledge base once: tech fingerprints and WAF rules."""
    global _KB_TECH, _KB_WAF, _KB_LOADED
    if _KB_LOADED:
        return
    _KB_LOADED = True
    try:
        from lowhunt import kb
    except Exception:
        return
    try:
        rows = kb.load("tech", default=[]) or []
        _KB_TECH = tuple(
            (str(row.get("name") or ""), tuple(str(w) for w in row.get("words") or []))
            for row in rows
            if row.get("name") and row.get("words")
        )
    except Exception:
        _KB_TECH = ()
    try:
        _KB_WAF = dict(kb.load("waf", default={}) or {})
    except Exception:
        _KB_WAF = {}


def kb_tech_count() -> int:
    """How many technology fingerprints the knowledge base contributes."""
    _load_kb()
    return len(_KB_TECH)


@dataclass(slots=True)
class TechProfile:
    """Names plus a WAF hint, in first-seen order."""

    names: list[str] = field(default_factory=list)
    waf: str = ""

    def add(self, name: str) -> None:
        if name and name not in self.names and len(self.names) < 24:
            self.names.append(name)

    def as_tuple(self) -> tuple[str, ...]:
        return tuple(self.names)


def _header(snapshot, name: str) -> str:
    return snapshot.header(name) if snapshot is not None else ""


def profile(snapshot, body: str = "") -> TechProfile:
    """Best-effort stack inventory from one response."""
    out = TechProfile()
    if snapshot is None:
        return out
    server = _header(snapshot, "server")
    powered = _header(snapshot, "x-powered-by")
    cookies = " ".join(snapshot.headers_multi("set-cookie")) if hasattr(snapshot, "headers_multi") else ""
    text = (body or "")[:200_000]
    lowered = (server + " " + powered).lower()

    for label, kind, pattern in _RULES:
        if kind == "server" and re.search(pattern, server, re.I):
            out.add(label)
        elif kind == "x-powered-by" and re.search(pattern, powered, re.I):
            out.add(label)
        elif kind == "cookie" and cookies and re.search(pattern, cookies, re.I):
            out.add(label)
        elif kind == "header" and re.search(pattern, lowered):
            out.add(label)
        elif kind == "body" and re.search(pattern, text, re.I):
            out.add(label)

    _load_kb()
    if _KB_TECH:
        haystack = (server + " " + powered + " " + cookies + " " + text[:50_000]).lower()
        for name, words in _KB_TECH:
            for word in words:
                if word.lower() in haystack:
                    out.add(name)
                    break

    for header in _WAF_HEADERS:
        if snapshot.header(header):
            out.waf = header
            break
    if not out.waf and re.search(r"cloudflare", lowered):
        out.waf = "cloudflare"
    if not out.waf and _KB_WAF:
        out.waf = _kb_waf(server, powered, cookies, text)
    return out


def _kb_waf(server: str, powered: str, cookies: str, body: str) -> str:
    """First WAF whose header or cookie rule matches. Empty when none does."""
    lowered_headers = {k.lower(): v for k, v in (("server", server), ("x-powered-by", powered)) if v}
    for name, row in _KB_WAF.items():
        rules = (row or {}).get("rules") or {}
        for header, pattern in rules.get("headers") or []:
            value = lowered_headers.get(str(header))
            if not value:
                continue
            try:
                if re.search(str(pattern), value, re.I):
                    return str(name)
            except re.error:
                continue
        for pattern in rules.get("cookies") or []:
            if not cookies:
                continue
            try:
                if re.search(str(pattern), cookies, re.I):
                    return str(name)
            except re.error:
                continue
    return ""


__all__ = ["TechProfile", "profile"]
