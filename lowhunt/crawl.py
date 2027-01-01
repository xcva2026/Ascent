"""Crawler: breadth-first, scope-bound, and cheap.

Deliberate limits, all configurable:

* ``max_pages`` / ``max_depth`` bound the walk;
* static assets are skipped unless asked for (they carry no findings here);
* every candidate URL is canonicalised before it enters the frontier, so
  ``/a``, ``/a/``, ``/a?utm_source=x`` and ``/a#top`` count as one page;
* the frontier is drained in *waves*, one per depth level, which makes the
  crawl progress legible in the log and gives a natural stop condition.

Parsing uses :mod:`html.parser` rather than BeautifulSoup. The standard library
parser is stricter about malformed markup than a browser but never mangles an
attribute value, and it keeps the dependency footprint at zero for the part of
the tool that runs against every page.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import AsyncIterator, Iterable
from urllib.parse import urlsplit

from lowhunt.config import ScanConfig
from lowhunt.models import Field, Form, Observation
from lowhunt import sitemap
from lowhunt.scope import Scope
from lowhunt.transport import Transport
from lowhunt.utils import LOG, absolutize, canonical_key, is_static, strip_tracking

# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #

_LINK_ATTRS = {"a": "href", "area": "href", "link": "href"}
_SCRIPT_ATTRS = {"script": "src", "iframe": "src", "frame": "src"}
_MEDIA_ATTRS = {"img": "src", "source": "src", "video": "src", "audio": "src", "embed": "src"}

#: (?<!:) is load-bearing: without it the // in https:// starts a comment.
#: Sitemap documents fetched per target. An index of indexes is already unusual;
#: twenty is generous and still bounded.
_SITEMAP_FETCH_LIMIT = 20

_JS_COMMENT = re.compile(r"(?<!:)//[^\n]*|/\*.*?\*/", re.S)

_JS_ENDPOINT = re.compile(
    r"""["'`]("""
    r"""(?:https?://[^"'`\s]{4,200})"""
    r"""|(?:/(?:api|v\d|rest|graphql|internal|admin|service)[^"'`\s]{0,180})"""
    r""")["'`]""",
    re.I,
)
_JS_ABSOLUTE = re.compile(r"""["'`](https?://[^"'`\s]{6,200})["'`]""")


@dataclass(slots=True)
class Page:
    """Raw extraction output before it is paired with a snapshot."""

    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)
    inline_js: list[str] = field(default_factory=list)
    base_href: str = ""


class _PageParser(HTMLParser):
    """Collects *raw* references; resolution happens once, after parsing.

    Deferring matters because ``<base href>`` can appear after references that
    it nonetheless governs. Resolving during parsing would bind those earlier
    references to the wrong origin.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self.raw_links: list[str] = []
        self.raw_scripts: list[str] = []
        self.raw_forms: list[dict] = []
        self._form_stack: list[dict] = []
        self._script_depth = 0
        self._script_buf: list[str] = []
        self._style_depth = 0

    # -- tags -------------------------------------------------------------- #

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()

        if tag == "base" and attr.get("href"):
            self.page.base_href = attr["href"]
            return

        if tag in _LINK_ATTRS and attr.get(_LINK_ATTRS[tag]):
            self.raw_links.append(attr[_LINK_ATTRS[tag]])
        elif tag in _SCRIPT_ATTRS and attr.get(_SCRIPT_ATTRS[tag]):
            self.raw_scripts.append(attr[_SCRIPT_ATTRS[tag]])
        elif tag in _MEDIA_ATTRS and attr.get(_MEDIA_ATTRS[tag]):
            if tag in ("embed", "iframe"):
                self.raw_links.append(attr[_MEDIA_ATTRS[tag]])
        elif tag == "form":
            self._form_stack.append({
                "action_raw": attr.get("action", ""),
                "method": (attr.get("method") or "get").lower(),
                "fields": [],
            })
        elif tag in ("input", "select", "textarea", "button") and self._form_stack:
            name = attr.get("name", "")
            if not name:
                return
            ftype = (attr.get("type") or "text").lower() or "text"
            self._form_stack[-1]["fields"].append(
                Field(
                    name=name,
                    type=ftype,
                    value=attr.get("value", ""),
                    accept=attr.get("accept", "") or "",
                )
            )
        elif tag == "script":
            self._script_depth += 1
            self._script_buf = []
        elif tag == "style":
            self._style_depth += 1
        elif tag == "meta" and attr.get("http-equiv", "").lower() == "refresh":
            match = re.search(r"url=([^;\s]+)", attr.get("content", ""), re.I)
            if match:
                self.raw_links.append(match.group(1))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "form" and self._form_stack:
            self.raw_forms.append(self._form_stack.pop())
        elif tag == "script" and self._script_depth:
            self._script_depth -= 1
            blob = "".join(self._script_buf).strip()
            if blob:
                self.page.inline_js.append(blob)
                for match in _JS_ENDPOINT.finditer(_strip_js_comments(blob)):
                    self.raw_links.append(match.group(1))
            self._script_buf = []
        elif tag == "style" and self._style_depth:
            self._style_depth -= 1

    # -- data -------------------------------------------------------------- #

    def handle_data(self, data: str) -> None:
        if self._script_depth:
            self._script_buf.append(data)

    def handle_comment(self, data: str) -> None:
        text = data.strip()
        if text and len(text) < 1000:
            self.page.comments.append(text)


def _raw_from_parser(html: str) -> dict:
    parser = _PageParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:  # pragma: no cover - malformed markup
        LOG.debug("markup parse failed: %s", exc)
    return {
        "links": parser.raw_links,
        "scripts": parser.raw_scripts,
        "forms": parser.raw_forms,
        "comments": parser.page.comments,
        "inline_js": parser.page.inline_js,
        "base_href": parser.page.base_href,
    }


def _load_fast(html: str) -> dict | None:
    """Raw extraction from the Rust fast path, or None to stay on Python."""
    from lowhunt import fastcrawl

    if not fastcrawl.enabled():
        return None
    return fastcrawl.parse_raw(html)


def parse_page(html: str, base_url: str) -> Page:
    raw = _load_fast(html)
    if raw is None:
        raw = _raw_from_parser(html)

    page = Page()
    page.base_href = raw.get("base_href") or ""
    page.comments = list(raw.get("comments") or ())
    page.inline_js = list(raw.get("inline_js") or ())

    # base_url is the document URL; a base href can only narrow it
    base = base_url
    if page.base_href:
        resolved_base = absolutize(base_url, page.base_href)
        if resolved_base:
            base = resolved_base

    def resolve(refs: Iterable[str]) -> list[str]:
        out: list[str] = []
        for ref in refs:
            absolute = absolutize(base, ref)
            if absolute:
                out.append(strip_tracking(absolute))
        return list(dict.fromkeys(out))

    page.links = resolve(raw.get("links") or ())
    page.scripts = resolve(raw.get("scripts") or ())
    forms = []
    for spec in raw.get("forms") or ():
        action = spec.get("action_raw", spec.get("action", "")) or ""
        method = spec.get("method") or "get"
        fields = tuple(
            field if isinstance(field, Field) else Field(
                name=field.get("name", ""),
                type=field.get("type", "text"),
                value=field.get("value", ""),
                accept=field.get("accept", ""),
            )
            for field in spec.get("fields") or ()
        )
        forms.append(Form(action=absolutize(base, action) or base, method=method, fields=fields))
    page.forms = forms
    page.inline_js = [js for js in page.inline_js if len(js) < 200_000]
    return page
#: Things a bundle references that are not worth probing as endpoints.
_JS_ASSETS = (".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
              ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4")


def _looks_like_login(markup: str) -> bool:
    """A password field plus a login-ish word: the shape of a login wall."""
    lowered = markup.lower()
    has_password = 'type="password"' in lowered or "type='password'" in lowered
    if not has_password:
        return False
    return any(word in lowered for word in ("login", "sign in", "signin", "密码", "登录"))


def _render_hits_a_login_wall(authenticated: bool, raw: str, rendered: str) -> bool:
    """True when the render saw a login page the authenticated fetch did not."""
    if not authenticated:
        return False
    return _looks_like_login(rendered) and not _looks_like_login(raw)


def _looks_like_js(url: str, snap) -> bool:
    """True for something worth mining: a .js/.mjs file, or a JS content type."""
    lowered = url.split("?")[0].lower()
    if lowered.endswith((".js", ".mjs")):
        return True
    content_type = ""
    try:
        content_type = str(snap.header("content-type") or "").lower()
    except Exception:  # noqa: S110 - a missing helper is not worth an error
        return False
    return "javascript" in content_type


def _strip_js_comments(text: str) -> str:
    """Drop comment bodies before scanning a script for endpoints.

    A URL that only survives in a comment was removed from the build. Crawling it
    is not free: the endpoint enters the inventory as a fetched page and every
    later probe pays for a request that answers 404.
    """
    return _JS_COMMENT.sub(" ", text)


def mine_js_endpoints(scripts: Iterable[str]) -> list[str]:
    """Absolute URLs and API-ish paths mentioned in external script sources.

    A single-page app keeps its whole backend in a bundle, and those calls are
    nearly always relative: fetch('/api/users'). This used to look only for
    absolute http(s) URLs, so every SPA's endpoints stayed invisible while the
    docstring promised otherwise.
    """
    out: list[str] = []
    for blob in scripts:
        for match in _JS_ENDPOINT.finditer(_strip_js_comments(blob)):
            value = match.group(1)
            if value.lower().endswith(_JS_ASSETS):
                continue
            out.append(value)
    return list(dict.fromkeys(out))


@dataclass(slots=True)
class Robots:
    disallow: tuple[str, ...] = ()
    allow: tuple[str, ...] = ()
    sitemaps: tuple[str, ...] = ()
    crawl_delay: float = 0.0

    @classmethod
    def parse(cls, text: str) -> "Robots":
        disallow: list[str] = []
        allow: list[str] = []
        sitemaps: list[str] = []
        delay = 0.0
        agents: list[str] = []
        #: A User-agent line after a rule starts a *new* group. Without this reset the
        #: second group inherits the first one's agents, so "User-agent: *" from an
        #: earlier group makes a later "BadBot" rule apply to us as well.
        seen_rule = False
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if key == "user-agent":
                if seen_rule:
                    agents = []
                    seen_rule = False
                agents.append(value.lower())
            elif key in ("disallow", "allow") and value:
                seen_rule = True
                if not agents or any(a in ("*", "lowhunt") for a in agents):
                    (disallow if key == "disallow" else allow).append(value)
            elif key in ("disallow", "allow"):
                # An empty value ("Disallow:") is still part of the group: it ends the
                # agent list, it just does not add a pattern.
                seen_rule = True
            elif key == "sitemap":
                sitemaps.append(value)
            elif key == "crawl-delay":
                try:
                    delay = float(value)
                except ValueError:
                    pass
        return cls(tuple(disallow), tuple(allow), tuple(sitemaps), delay)

    def blocked(self, path: str) -> bool:
        if not self.disallow:
            return False
        # longest match wins, in line with RFC 9309
        best_len = -1
        verdict = False
        for pattern in self.allow:
            if pattern == "/" or path.startswith(pattern):
                if len(pattern) > best_len:
                    best_len, verdict = len(pattern), False
        for pattern in self.disallow:
            if pattern == "/" or path.startswith(pattern):
                if len(pattern) > best_len:
                    best_len, verdict = len(pattern), True
        if self.disallow == ("/",) and path == "/robots.txt":
            return False
        return verdict


# --------------------------------------------------------------------------- #
# Spider
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class CrawlStats:
    queued: int = 0
    fetched: int = 0
    skipped_scope: int = 0
    skipped_static: int = 0
    skipped_robots: int = 0
    skipped_dupe: int = 0
    failed: int = 0
    timed_out: int = 0
    depth_reached: int = 0
    #: sitemap documents read (not pages crawled) - the incremental pass
    sitemaps: int = 0


class Spider:
    def __init__(
        self,
        config: ScanConfig,
        transport: Transport,
        scope: Scope,
        seed_urls: Iterable[str] = (),
        renderer: object | None = None,
    ) -> None:
        self.config = config
        self.transport = transport
        self.scope = scope
        #: optional lowhunt.render.Renderer; None means "parse raw HTML only"
        self.renderer = renderer
        #: a render runs in an anonymous browser, so with a configured login it can
        #: land on the login wall while the authenticated fetch did not. Then the
        #: render is worse than useless and gets dropped.
        self._authenticated = False
        try:
            from lowhunt import auth as _auth

            self._authenticated = bool(_auth.settings(config))
        except Exception:  # noqa: S110 - a broken auth block is reported elsewhere
            self._authenticated = False
        self.stats = CrawlStats()
        self._seen: set[str] = set()
        #: URLs discovered outside the link graph (scripts, sitemaps). The page
        #: lane appends here while the crawl is running; each wave drains it, so
        #: an endpoint found in a bundle is still fetched in this same crawl.
        self.extra: list[tuple[str, int]] = []
        self._seed = list(dict.fromkeys(seed_urls))
        # A seed the tool itself produced (a port found open by --port-scan) is
        # in scope by construction: refusing it would make the discovery useless.
        self._granted = {_origin(seed) for seed in self._seed if _origin(seed)}
        self._robots = Robots()

    async def _expand_sitemaps(self) -> list[str]:
        """Read the sitemap tree and return the page URLs worth crawling.

        A sitemap lists what the link graph forgets, which is why it is read
        rather than fetched: the document itself is not a page. Nested indexes
        are followed to a fixed depth, and the whole pass is capped by requests
        and by URLs so a large site cannot turn discovery into a crawl of its
        sitemap generator.
        """
        limit = int(getattr(self.config, "sitemap_urls", 200) or 0)
        if limit <= 0:
            return []
        # Only what robots.txt advertised. Guessing /sitemap.xml costs a request on
        # every site that has none, and a speculative probe that answers 404 is
        # indistinguishable from a slow crawl to whoever is watching the logs.
        advertised = list(self._robots.sitemaps)[:3]
        if not advertised:
            return []
        queue: list[tuple[str, int]] = [
            (url, 0) for url in advertised if self.scope.allows(url)
        ]
        pages: list[tuple[str, str]] = []
        fetched = 0
        while queue and fetched < _SITEMAP_FETCH_LIMIT:
            url, depth = queue.pop(0)
            if fetched >= _SITEMAP_FETCH_LIMIT or self.transport.budget_left <= 1:
                break
            snapshot = await self.transport.get(url, cache=False)
            fetched += 1
            self.stats.sitemaps += 1
            if snapshot is None or snapshot.error or snapshot.status != 200:
                continue
            document = sitemap.parse(sitemap.decode(snapshot.body))
            if document.empty:
                continue
            pages.extend(document.urls)
            if depth + 1 < sitemap.MAX_DEPTH:
                for nested in document.sitemaps[:5]:
                    if self.scope.allows(nested):
                        queue.append((nested, depth + 1))
        days = int(getattr(self.config, "sitemap_since_days", 0) or 0)
        chosen = sitemap.urls(sitemap.recent(pages, days), self.scope, limit)
        if chosen:
            LOG.debug("sitemap: %d url(s) from %d document(s)", len(chosen), fetched)
        return chosen

    # -- public ------------------------------------------------------------ #

    def enqueue(self, url: str, depth: int = 1) -> None:
        """Offer a URL found outside the link graph; admission decides."""
        if url:
            self.extra.append((url, depth))

    async def crawl(self) -> AsyncIterator[Observation]:
        await self._load_robots()

        frontier: list[tuple[str, int]] = [(u, 0) for u in self._seed if self._admit(u, 0)]
        for url in await self._expand_sitemaps():
            if self._admit(url, 0):
                frontier.append((url, 0))

        depth = 0
        while frontier and self.stats.fetched < self.config.max_pages:
            # max_pages is a cap, not a suggestion: a whole wave used to be
            # started regardless of the room left, so "max_pages 2" on a page
            # with nine links fetched ten pages. Slice the wave to the remaining
            # budget and carry the rest to the next iteration.
            while self.extra:
                url, extra_depth = self.extra.pop()
                if self._admit(url, extra_depth):
                    frontier.append((url, extra_depth))
            room = self.config.max_pages - self.stats.fetched
            wave, carry = frontier[:room], frontier[room:]
            frontier = []
            self.stats.depth_reached = max(self.stats.depth_reached, depth)

            # One unresponsive host must not stall the whole crawl, so a wave is
            # bounded as a unit rather than only per request. The margin is
            # generous: a wave legitimately takes up to retries x timeout.
            wave_timeout = self.config.timeout * (self.config.retries + 2)
            tasks = {
                asyncio.create_task(self._fetch_one(url)): (url, level)
                for url, level in wave
            }
            done, pending = await asyncio.wait(tasks.keys(), timeout=wave_timeout)
            for task in pending:
                task.cancel()
                self.stats.timed_out += 1
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

            next_level: list[tuple[str, int]] = []
            for task in done:
                url, _level = tasks[task]
                try:
                    obs = task.result()
                except Exception as exc:
                    self.stats.failed += 1
                    LOG.debug("crawl error on %s: %s", url, exc)
                    continue
                if obs is None:
                    continue
                self.stats.fetched += 1
                yield obs
                if depth >= self.config.max_depth:
                    continue
                for link in self._children(obs):
                    if self._admit(link, depth + 1):
                        next_level.append((link, depth + 1))
            if depth >= self.config.max_depth:
                break
            # breadth-first: carried pages first (same level), then the new links;
            # the frontier never holds more than the budget can still afford
            remaining = self.config.max_pages - self.stats.fetched
            frontier = (carry + next_level)[: max(remaining, 0)]
            depth += 1
            if self.stats.fetched >= self.config.max_pages:
                break

    # -- internals --------------------------------------------------------- #

    async def _load_robots(self) -> None:
        if not self.config.respect_robots:
            return
        url = self.scope.target.root + "robots.txt"
        snap = await self.transport.get(url, cache=True)
        if snap is None or snap.error or snap.status != 200:
            return
        self._robots = Robots.parse(snap.text(100_000))
        if self._robots.crawl_delay:
            LOG.info("robots.txt requests crawl-delay=%ss", self._robots.crawl_delay)

    def _admit(self, url: str, depth: int) -> bool:
        if depth > self.config.max_depth:
            return False
        if not url or not (self.scope.allows(url) or self._granted_origin(url)):
            self.stats.skipped_scope += 1
            return False
        if not self.config.include_static and is_static(url):
            self.stats.skipped_static += 1
            return False
        key = canonical_key(url)
        if key in self._seen:
            self.stats.skipped_dupe += 1
            return False
        if self.config.respect_robots and self._robots.blocked(urlsplit(url).path or "/"):
            self.stats.skipped_robots += 1
            LOG.debug("robots.txt disallows %s", url)
            return False
        self._seen.add(key)
        self.stats.queued += 1
        return True

    async def _fetch_one(self, url: str) -> Observation | None:
        snap = await self.transport.get(url, follow=True)
        if snap is None:
            return None
        if snap.error:
            self.stats.failed += 1
            return None
        final_url = snap.request.url or url
        # A redirect that leaves the scope is a link to somebody else's site. Parsing
        # what we find there puts another host's headers and forms into this report -
        # on a real run, scanme.nmap.org redirects to nmap.org, and two findings were
        # duly filed against a site we never scanned. Stop at the boundary instead.
        final_host = (urlsplit(final_url).hostname or "").lower()
        if final_host and not self.scope.allows_host(final_host):
            self.stats.skipped_scope += 1
            LOG.info("off-site redirect not followed: %s -> %s", url, final_url)
            return None
        # The observation keeps the *requested* URL, because that is the address
        # a user (and therefore an attacker) can reach: parameters that triggered
        # a redirect must not disappear from the checks' view.
        if not snap.is_html:
            # A bundle is the only place a single-page app names its backend, so
            # mine it instead of treating it as a dead end. Without this the
            # crawler downloaded app.js and then asked it nothing.
            mined: tuple[str, ...] = ()
            if _looks_like_js(url, snap):
                found: list[str] = []
                for ref in mine_js_endpoints([snap.text(500_000)]):
                    absolute = absolutize(final_url, ref)
                    if absolute:
                        found.append(strip_tracking(absolute))
                mined = tuple(dict.fromkeys(found))
            return Observation(url=url, snapshot=snap, depth=0, links=mined)
        # A shell renders to nothing useful; when a renderer is present its DOM
        # replaces the raw body for extraction only - the snapshot itself stays
        # raw, because that is what the checks must judge.
        html = snap.text()
        called: tuple[str, ...] = ()
        if self.renderer is not None:
            if hasattr(self.renderer, "dom_with_requests"):
                rendered, called = await self.renderer.dom_with_requests(final_url)
            else:                        # a renderer double that only knows dom()
                rendered = await self.renderer.dom(final_url)
            if rendered and _render_hits_a_login_wall(self._authenticated, html, rendered):
                LOG.info("render looked anonymous for %s; keeping the authenticated "
                         "response instead", final_url)
                rendered = None
            if rendered:
                html = rendered
        page = parse_page(html, final_url)
        return Observation(
            url=url,
            snapshot=snap,
            links=tuple(page.links),
            forms=tuple(page.forms),
            scripts=tuple(page.scripts),
            comments=tuple(page.comments),
            inline_js=tuple(page.inline_js),
            xhr=self._in_scope(called),
        )

    def _granted_origin(self, url: str) -> bool:
        return _origin(url) in self._granted

    def _in_scope(self, urls) -> tuple[str, ...]:
        return tuple(url for url in dict.fromkeys(urls or ())
                     if self.scope.allows(url) or self._granted_origin(url))

    def _children(self, obs: Observation) -> list[str]:
        out: list[str] = list(obs.links)
        out.extend(obs.scripts)
        out.extend(f.action for f in obs.forms if f.action)
        # Endpoints the rendered page called are real pages of the application,
        # whether or not anything links to them.
        out.extend(getattr(obs, "xhr", ()) or ())
        return out


def _origin(url: str) -> str:
    """scheme://host:port, so a granted seed vouches for its own origin only."""
    parts = urlsplit(url or "")
    if not parts.scheme or not parts.netloc:
        return ""
    return "%s://%s" % (parts.scheme, parts.netloc.lower())


__all__ = ["CrawlStats", "Page", "Robots", "Spider", "mine_js_endpoints", "parse_page"]
