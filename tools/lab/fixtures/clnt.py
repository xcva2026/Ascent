"""WSTG-CLNT: client-side.

Five rows that all live in the page the browser receives: a reflected parameter, a
JSONP callback, an eval sink, a DOM redirect fed from the query string, and a
third-party bundle with no integrity hash.

Deliberately no browser: every one of these is visible in the served HTML. The rows
that need real JavaScript execution (stored DOM XSS, postMessage) stay out until the
lab can prove them, which is the honest way round.

LH-MIX-002 (form posting to plaintext) moved to the CRYP family: it refuses to run on
an http origin, so planting it here would be a test of nothing.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for CLNT.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE

DEFAULT_HEADERS = BASE

HOME = """<html><body><h1>client lab</h1>
<ul>
<li><a href="/search?q=hi">search</a></li>
<li><a href="/api/jsonp?callback=cb">json</a></li>
<li><a href="/js-eval">widget</a></li>
<li><a href="/dom-sink">dashboard</a></li>
<li><a href="/socket-page">live feed</a></li>
<li><a href="/widget-frame">widget host</a></li>
<li><a href="/nav?next=/safe">nav</a></li>
<li><a href="/third-party">vendor</a></li>
<li><a href="/url-token?token=abc123">share</a></li>
<li><a href="/local-storage">settings</a></li>
<li><a href="/tabnabbing">partner</a></li>
<li><a href="/postmessage">frame</a></li>
<li><a href="/clobber">config</a></li>
<li><a href="/data-uri">viewer</a></li>
<li><a href="/domain">sso</a></li>
<li><a href="/js-uri">action</a></li>
<li><a href="/autocomplete">sign in</a></li>
<li><a href="/jwt-jku">api token</a></li>
<li><a href="/jwt-jwk">api token 2</a></li>
<li><a href="/proto-merge">merge</a></li>
<li><a href="/window-open">open</a></li>
</ul></body></html>"""

#: eval on a value the page itself built: the classic sink that turns a string bug
#: into script execution.
EVAL_PAGE = """<html><body><h1>widget</h1>
<script>var cfg = eval("(" + document.body.dataset.cfg + ")");</script>
</body></html>"""

#: A DOM redirect reading the query string. No Location header, so nothing
#: server-side can see it - only reading the script does.
NAV_PAGE = """<html><body><h1>navigating</h1>
<script>var next = location.search; location.href = next;</script>
</body></html>"""

VENDOR_PAGE = """<html><body><h1>vendor</h1>
<script src="https://cdn.example.test/lib.js"></script>
<link rel="stylesheet" href="https://cdn.example.test/theme.css">
</body></html>"""

DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-CLNT-001",
        family="WSTG-CLNT",
        path="/search",
        expects=("LH-XSS-001",),
        summary="query value echoed into the body without encoding",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-002",
        family="WSTG-CLNT",
        path="/api/jsonp",
        expects=("LH-API-001",),
        summary="JSONP callback name reflected into executable JavaScript",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-003",
        family="WSTG-CLNT",
        path="/js-eval",
        expects=("LH-JSC-001",),
        summary="inline script calls eval on document-provided data",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-004",
        family="WSTG-CLNT",
        path="/nav",
        expects=("LH-RDR-002",),
        summary="location.href assigned from location.search",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-006",
        family="WSTG-CLNT",
        path="/url-token?token=",
        expects=("LH-TOK-002",),
        summary="credential-shaped token in a URL",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-010",
        family="WSTG-CLNT",
        path="/socket-page",
        expects=("LH-WS-001",),
        summary="WebSocket upgrade accepted for any Origin",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-009",
        family="WSTG-CLNT",
        path="/widget-frame",
        expects=("LH-PROTO-001",),
        summary="message listener with no origin check feeding innerHTML",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-008",
        family="WSTG-CLNT",
        path="/dom-sink",
        expects=("LH-DOMX-001",),
        summary="inline script writes location.hash into innerHTML",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-007",
        family="WSTG-CLNT",
        path="/local-storage",
        expects=("LH-TOK-003",),
        summary="access token written to localStorage",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-005",
        family="WSTG-CLNT",
        path="/third-party",
        expects=("LH-SRI-001",),
        summary="cross-origin script and stylesheet without integrity",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-011",
        family="WSTG-CLNT",
        path="/tabnabbing",
        expects=("LH-CLT-001",),
        summary="a _blank link without rel=noopener",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-012",
        family="WSTG-CLNT",
        path="/postmessage",
        expects=("LH-CLT-002",),
        summary="postMessage broadcasts to '*'",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-013",
        family="WSTG-CLNT",
        path="/clobber",
        expects=("LH-CLT-003",),
        summary="a named form can shadow the global window.config",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-014",
        family="WSTG-CLNT",
        path="/data-uri",
        expects=("LH-CLT-004",),
        summary="a link loads a data:text/html document in the page origin",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-015",
        family="WSTG-CLNT",
        path="/domain",
        expects=("LH-CLT-005",),
        summary="document.domain is relaxed to the parent domain",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-016",
        family="WSTG-CLNT",
        path="/js-uri",
        expects=("LH-CLT-006",),
        summary="a link uses a javascript: URI",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-017",
        family="WSTG-CLNT",
        path="/autocomplete",
        expects=("LH-FRM-004",),
        summary="password input allows browser autocomplete",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-018",
        family="WSTG-CLNT",
        path="/jwt-jku",
        expects=("LH-TOK-005",),
        summary="a JWT header points the verifier at a remote jku URL",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-019",
        family="WSTG-CLNT",
        path="/jwt-jwk",
        expects=("LH-TOK-006",),
        summary="a JWT header embeds its own jwk key",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-020",
        family="WSTG-CLNT",
        path="/proto-merge",
        expects=("LH-PROTO-002",),
        summary="URL query parameters are merged into an object with Object.assign",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CLNT-021",
        family="WSTG-CLNT",
        path="/window-open",
        expects=("LH-CLT-007",),
        summary="window.open receives a target built from location.hash",
        milestone="seeded",
    ),
)

#: A dashboard that writes the fragment into the DOM: the classic DOM XSS pair.
DOM_SINK = (
    "<html><body><h1>dashboard</h1><div id=out></div>"
    "<script>document.getElementById('out').innerHTML = location.hash.slice(1);</script>"
    "</body></html>"
)


#: A widget host that accepts messages from anywhere: no origin comparison, and
#: the payload goes straight into the DOM.
WIDGET = (
    "<html><body><h1>widget host</h1><div id=slot></div>"
    "<script>window.addEventListener(\'message\', function (e) {"
    "document.getElementById(\'slot\').innerHTML = e.data; });</script>"
    "</body></html>"
)


#: A page that opens a socket with no origin gate on the server side either.
SOCKET_PAGE = (
    "<html><body><h1>live feed</h1>"
    "<script>var ws = new WebSocket(\"/live\");</script>"
    "</body></html>"
)

#: The upgrade path this family wants answered by the runner.
WS_ROUTES = ("/live",)


def handle(path: str, query: dict[str, list[str]]):
    """Echo endpoints: these two rows are about what the server mirrors back."""
    if path == "/search":
        term = (query.get("q") or [""])[0]
        # mirrored verbatim on purpose: no encoding, no escaping
        body = "<html><body>results for " + term + "</body></html>"
        return 200, body, BASE
    if path == "/api/jsonp":
        callback = (query.get("callback") or ["cb"])[0]
        return 200, callback + '({"ok":true});', (("Content-Type", "application/javascript"),)
    return None


ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    "/js-eval": (200, EVAL_PAGE, BASE),
    "/dom-sink": (200, DOM_SINK, BASE),
    "/widget-frame": (200, WIDGET, BASE),
    "/socket-page": (200, SOCKET_PAGE, BASE),
    "/nav": (200, NAV_PAGE, BASE),
    "/third-party": (200, VENDOR_PAGE, BASE),
    #: A session token pasted into a link: it lands in logs, history and Referer.
    "/url-token": (
        200,
        "<html><body>shared item</body></html>",
        BASE,
    ),
    #: The token kept where any injected script can read it.
    "/local-storage": (
        200,
        "<html><body>settings</body></html>"
        "<script>localStorage.setItem(\"access_token\", \"eyJhbGciOiJIUzI1NiJ9.abc.def\");"
        "</script>",
        BASE,
    ),
    "/tabnabbing": (
        200,
        '<html><body><h1>partner</h1>'
        '<a href="https://partner.example.test" target="_blank">open partner</a>'
        '</body></html>',
        BASE,
    ),
    "/postmessage": (
        200,
        "<html><body><h1>frame</h1>"
        "<script>window.parent.postMessage({ok: true}, \"*\");</script>"
        "</body></html>",
        BASE,
    ),
    "/clobber": (
        200,
        "<html><body><h1>config</h1><form id=\"config\"></form>"
        "<script>window.config.endpoint = \"/admin\";</script>"
        "</body></html>",
        BASE,
    ),
    "/data-uri": (
        200,
        '<html><body><h1>viewer</h1>'
        '<a href="data:text/html,%3Cscript%3Ealert(1)%3C/script%3E">open</a>'
        '</body></html>',
        BASE,
    ),
    "/domain": (
        200,
        '<html><body><h1>sso</h1>'
        '<script>document.domain = "example.test";</script>'
        '</body></html>',
        BASE,
    ),
    "/js-uri": (
        200,
        '<html><body><h1>action</h1><a href="javascript:void(0)">go</a></body></html>',
        BASE,
    ),
    "/autocomplete": (
        200,
        '<html><body><h1>sign in</h1><form method="post" action="/login">'
        '<input name="user"><input type="password" name="password"></form></body></html>',
        BASE,
    ),
    "/jwt-jku": (
        200,
        '<html><body><h1>api token</h1><script>var t = "'
        'eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHBzOi8va2V5cy5leGFtcGxlLnRlc3Qvandrcy5qc29uIn0'
        '.eyJzdWIiOiIxIiwiZXhwIjoxOTk5OTk5OTk5fQ.c2ln";</script></body></html>',
        BASE,
    ),
    "/jwt-jwk": (
        200,
        '<html><body><h1>api token</h1><script>var t = "'
        'eyJhbGciOiJSUzI1NiIsImp3ayI6eyJrdHkiOiJSU0EiLCJuIjoiYWJjIiwiZSI6IkFRQUIifX0'
        '.eyJzdWIiOiIxIiwiZXhwIjoxOTk5OTk5OTk5fQ.c2ln";</script></body></html>',
        BASE,
    ),
    "/proto-merge": (
        200,
        "<html><body><h1>merge</h1><script>"
        "var params = new URLSearchParams(location.search);"
        "var target = {}; Object.assign(target, Object.fromEntries(params));"
        "</script></body></html>",
        BASE,
    ),
    "/window-open": (
        200,
        "<html><body><h1>open</h1><script>"
        'var next = location.hash.slice(1); window.open(next);'
        "</script></body></html>",
        BASE,
    ),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES", "WS_ROUTES"]
