"""WSTG-CONF: configuration and deployment.

This family is the quiet one: every page ships a complete, correct header set, and
exactly one page is missing exactly one thing. That isolation is the whole value - if
every response were bare, five missing-header rules would fire everywhere and a real
regression (one page quietly losing CSP) would be invisible.

The preflight rows are the exception, and deliberately so: COR-002 (advertised methods
and max-age) and COR-006 (echoed request headers with credentials) both describe the
same OPTIONS response, because a server with a sloppy preflight usually has both. They
still fail independently - break one condition and only that check goes quiet.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects.
Blocks: the per-family recall number for CONF.
"""

from __future__ import annotations

from lab.defects import Defect

HTML = ("Content-Type", "text/html; charset=utf-8")

#: A deployment that did the boring work. Every route starts from this and removes at
#: most one thing, so a finding points at one decision.
BASE: tuple[tuple[str, str], ...] = (
    HTML,
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), browsing-topics=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cross-Origin-Embedder-Policy", "require-corp"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Permitted-Cross-Domain-Policies", "none"),
    ("Cache-Control", "no-store"),
)

HOME = """<html><body><h1>configuration lab</h1>
<ul>
<li><a href="/conf-referrer">login</a></li>
<li><a href="/conf-permissions">media</a></li>
<li><a href="/conf-isolation">docs</a></li>
<li><a href="/statement">statement</a></li>
<li><a href="/proxy">proxy</a></li>
<li><a href="/api/rates">rates</a></li>
<li><a href="/api/cache-echo">cache echo</a></li>
<li><a href="/api/headers">api headers</a></li>
<li><a href="/weak">legacy page</a></li>
<li><a href="/banner">fronted app</a></li>
<li><a href="/null-origin">sandbox api</a></li>
<li><a href="/wildcard-cred">partner api</a></li>
<li><a href="/login-form">member sign in</a></li>
<li><a href="/wp-config.php.bak">backup</a></li>
<li><a href="/csp-weak">reports</a></li>
<li><a href="/xss-protection">legacy</a></li>
<li><a href="/csp-report-only">draft</a></li>
<li><a href="/xfo-invalid">embed</a></li>
<li><a href="/csp-double">mirror</a></li>
<li><a href="/perm-star">camera</a></li>
<li><a href="/csp-data">charts</a></li>
<li><a href="/csp-styles">theme</a></li>
<li><a href="/xfo-disagree">frame</a></li>
<li><a href="/no-charset">archive</a></li>
<li><a href="/referrer-odd">referrer</a></li>
<li><a href="/perm-broken">sensors</a></li>
<li><a href="/charset-clash">legacy</a></li>
<li><a href="/host-echo">reset</a></li>
<li><a href="/te-cl">proxy</a></li>
<li><a href="/cache-login">portal</a></li>
<li><a href="/swagger-blocked">api</a></li>
<li><a href="/oauth/authorize?response_type=token&client_id=web&redirect_uri=/cb&state=1">implicit</a></li>
<li><a href="/oauth/authorize?response_type=code&client_id=web&redirect_uri=/cb&state=1">code</a></li>
<li><a href="/uploads/">uploads</a></li>
<li><a href="/csp-nonce-a">nonce a</a></li>
<li><a href="/csp-nonce-b">nonce b</a></li>
</ul></body></html>"""

STATEMENT = """<html><body><h1>invoice 2026-114</h1>
<table><tr><td>account</td><td>4411-8832</td></tr>
<tr><td>total</td><td>128.00</td></tr></table></body></html>"""

SPEC = """{
  "openapi": "3.0.0",
  "info": {"title": "lab", "version": "1.0"},
  "servers": [{"url": "http://10.0.0.9:8080"}],
  "paths": {"/internal/audit": {"get": {}}, "/users": {"get": {}}}
}"""


def _without(*names: str) -> tuple[tuple[str, str], ...]:
    drop = {name.lower() for name in names}
    return tuple((name, value) for name, value in BASE if name.lower() not in drop)


DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-CONF-001",
        family="WSTG-CONF",
        path="/conf-referrer",
        expects=("LH-HDR-007",),
        summary="one HTML page with no Referrer-Policy, every sibling page correct",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-002",
        family="WSTG-CONF",
        path="/conf-permissions",
        expects=("LH-HDR-008",),
        summary="one HTML page with no Permissions-Policy",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-003",
        family="WSTG-CONF",
        path="/conf-isolation",
        expects=("LH-HDR-009",),
        summary="one HTML page without COOP / CORP / COEP",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-004",
        family="WSTG-CONF",
        path="/statement",
        expects=("LH-CAC-001",),
        summary="invoice page marked public, max-age=600",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-005",
        family="WSTG-CONF",
        path="/openapi.json",
        expects=("LH-DOC-002",),
        summary="published OpenAPI document listing /internal/audit",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-006",
        family="WSTG-CONF",
        path="/",
        expects=("LH-MTD-001",),
        summary="OPTIONS on the root advertises TRACE",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-007",
        family="WSTG-CONF",
        path="/",
        expects=("LH-MTD-002",),
        summary="TRACE is answered instead of refused",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-008",
        family="WSTG-CONF",
        path="/proxy",
        expects=("LH-MTD-003",),
        summary="a page advertises CONNECT in Allow",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-009",
        family="WSTG-CONF",
        path="/",
        expects=("LH-COR-002",),
        summary="preflight advertises PUT and DELETE and caches it for a day",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-010",
        family="WSTG-CONF",
        path="/",
        expects=("LH-COR-006",),
        summary="preflight echoes request headers and allows credentials",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-011",
        family="WSTG-CONF",
        path="/api/rates",
        expects=("LH-CAC-002",),
        summary="CORS response without Vary: Origin",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-013",
        family="WSTG-CONF",
        path="/csp-weak",
        expects=("LH-HDR-004",),
        summary="CSP allows 'unsafe-inline' in script-src",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-014",
        family="WSTG-CONF",
        path="/xss-protection",
        expects=("LH-HDR-010",),
        summary="retired X-XSS-Protection header still sent",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-015",
        family="WSTG-CONF",
        path="/csp-report-only",
        expects=("LH-HDR-013",),
        summary="CSP exists only in report-only mode",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-016",
        family="WSTG-CONF",
        path="/xfo-invalid",
        expects=("LH-HDR-014",),
        summary="X-Frame-Options carries a value no browser honours",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-017",
        family="WSTG-CONF",
        path="/csp-double",
        expects=("LH-HDR-018",),
        summary="two Content-Security-Policy headers on one response",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-018",
        family="WSTG-CONF",
        path="/perm-star",
        expects=("LH-HDR-016",),
        summary="Permissions-Policy grants camera/mic to *",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-019",
        family="WSTG-CONF",
        path="/csp-data",
        expects=("LH-HDR-019",),
        summary="CSP allows data: in script-src",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-020",
        family="WSTG-CONF",
        path="/csp-styles",
        expects=("LH-HDR-022",),
        summary="CSP allows inline styles",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-021",
        family="WSTG-CONF",
        path="/xfo-disagree",
        expects=("LH-HDR-023",),
        summary="X-Frame-Options contradicts frame-ancestors",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-022",
        family="WSTG-CONF",
        path="/no-charset",
        expects=("LH-HDR-015",),
        summary="HTML served without a charset declaration",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-023",
        family="WSTG-CONF",
        path="/referrer-odd",
        expects=("LH-HDR-017",),
        summary="Referrer-Policy token no browser knows",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-024",
        family="WSTG-CONF",
        path="/perm-broken",
        expects=("LH-HDR-020",),
        summary="Permissions-Policy syntax is malformed",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-025",
        family="WSTG-CONF",
        path="/charset-clash",
        expects=("LH-HDR-021",),
        summary="charset in header and meta disagree",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-026",
        family="WSTG-CONF",
        path="/host-echo",
        expects=("LH-HST-001",),
        summary="Host header reflected into a reset link",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-028",
        family="WSTG-CONF",
        path="/api/cache-echo",
        expects=("LH-CAC-007",),
        summary="an unkeyed header is reflected into a cacheable response",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-029",
        family="WSTG-CONF",
        path="/api/rates",
        expects=("LH-COR-001",),
        summary="CORS answers any origin with credentials allowed",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-030",
        family="WSTG-CONF",
        path="/",
        expects=("LH-HDR-003",),
        summary="the home page ships no Content-Security-Policy",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-031",
        family="WSTG-CONF",
        path="/weak",
        expects=("LH-HDR-005",),
        summary="a page ships no frame protection at all",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-032",
        family="WSTG-CONF",
        path="/weak",
        expects=("LH-HDR-006",),
        summary="the same bare page also skips X-Content-Type-Options",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-033",
        family="WSTG-CONF",
        path="/weak",
        expects=("LH-HDR-012",),
        summary="and announces no cross-domain policy decision",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-034",
        family="WSTG-CONF",
        path="/banner",
        expects=("LH-HDR-011",),
        summary="the Server header names a version an attacker can look up",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-035",
        family="WSTG-CONF",
        path="/null-origin",
        expects=("LH-COR-003",),
        summary="CORS trusts the null origin, which any sandboxed frame can claim",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-036",
        family="WSTG-CONF",
        path="/wildcard-cred",
        expects=("LH-COR-004",),
        summary="wildcard origin combined with credentials",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-037",
        family="WSTG-CONF",
        path="/login-form",
        expects=("LH-CAC-004",),
        summary="a page holding a password field is marked publicly cacheable",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-038",
        family="WSTG-CONF",
        path="/wp-config.php.bak",
        expects=("LH-FIL-001",),
        summary="a backup of the config file is served with credentials in it",
        milestone="seeded",
    ),

    Defect(
        id="LAB-CONF-027",
        family="WSTG-CONF",
        path="/te-cl",
        expects=("LH-HDR-024",),
        #: Demoted: the client stack normalises Transfer-Encoding before the snapshot
        #: is built, so no fixture can plant this without a raw-socket client. Same
        #: category as TLS-003/004 - not provable here, not a product miss.
        summary="Transfer-Encoding with Content-Length (not provable via the client stack)",
        milestone="demoted",
    ),
    Defect(
        id="LAB-CONF-012",
        family="WSTG-CONF",
        path="/cache-login",
        expects=("LH-CAC-005",),
        summary="Set-Cookie on a publicly cacheable response",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-039",
        family="WSTG-CONF",
        path="/oauth/authorize?response_type=token",
        expects=("LH-OAU-003",),
        summary="OAuth implicit flow returns tokens in the browser URL",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-040",
        family="WSTG-CONF",
        path="/oauth/authorize?response_type=code",
        expects=("LH-OAU-004",),
        summary="OAuth authorization code request without PKCE",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-041",
        family="WSTG-CONF",
        path="/uploads/",
        expects=("LH-EXPO-001",),
        summary="directory listing exposes files by name",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CONF-042",
        family="WSTG-CONF",
        path="/csp-nonce-b",
        expects=("LH-HDR-025",),
        summary="the same CSP nonce is reused on two different responses",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    #: 2026-12-13: routes behind the last eight lab-covered checks. They are listed
    #: here so the crawl can reach them; handle() serves the same bytes.
    "/weak": (200, "<html><body><h1>weak headers</h1></body></html>", (HTML,)),
    "/banner": (200, "<html><body>banner</body></html>",
                BASE + (("Server", "Apache/2.4.1 (Ubuntu)"),)),
    "/null-origin": (200, '{"ok": true}',
                     (("Content-Type", "application/json"),
                      ("Access-Control-Allow-Origin", "null"),
                      ("Access-Control-Allow-Credentials", "true"),
                      ("Cache-Control", "no-store"))),
    "/wildcard-cred": (200, '{"ok": true}',
                       (("Content-Type", "application/json"),
                        ("Access-Control-Allow-Origin", "*"),
                        ("Access-Control-Allow-Credentials", "true"),
                        ("Cache-Control", "no-store"))),
    "/login-form": (200,
                    ("<html><body><form method=post action=/session>"
                     "<input name=user><input name=pass type=password>"
                     "<button>sign in</button></form></body></html>"),
                    _without("Cache-Control") + (("Cache-Control", "public, max-age=600"),)),
    "/wp-config.php.bak": (200,
                           ("<?php define('DB_NAME', 'wordpress');"
                            "define('DB_PASSWORD', 'S3cretLabPass');"),
                           (("Content-Type", "application/octet-stream"),
                            ("Cache-Control", "no-store"))),
    "/conf-referrer": (200, "<html><body>sign in</body></html>", _without("Referrer-Policy")),
    "/conf-permissions": (200, "<html><body>media</body></html>", _without("Permissions-Policy")),
    "/conf-isolation": (
        200,
        "<html><body>docs</body></html>",
        _without(
            "Cross-Origin-Opener-Policy",
            "Cross-Origin-Resource-Policy",
            "Cross-Origin-Embedder-Policy",
        ),
    ),
    "/statement": (
        200,
        STATEMENT,
        _without("Cache-Control") + (("Cache-Control", "public, max-age=600"),),
    ),
    "/openapi.json": (200, SPEC, (("Content-Type", "application/json"), ("Cache-Control", "no-store"))),
    "/proxy": (200, "<html><body>proxy console</body></html>", BASE + (("Allow", "CONNECT"),)),
    #: ACAO is reflected per request and Vary is missing: a shared cache can hand
    #: one origin's grant to another. The reflection itself is served by handle().
    "/api/rates": (200, '{"rate": 1.2}', (("Content-Type", "application/json"),)),
    #: A preflight-shaped pair of headers on a normal GET, which is what the rule
    #: reads: any header allowed, credentials allowed, Vary present so the Vary rule
    #: stays quiet here.
    "/api/headers": (
        200,
        '{"ok": true}',
        (
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", "https://app.example.test"),
            ("Access-Control-Allow-Headers", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin"),
            ("Cache-Control", "no-store"),
        ),
    ),
    "/cache-login": (
        200,
        "<html><body><h1>portal</h1><p>welcome, bob</p></body></html>",
        _without("Cache-Control")
        + (
            ("Cache-Control", "public, max-age=600"),
            ("Set-Cookie", "view=1; Path=/; HttpOnly; SameSite=Lax"),
        ),
    ),
    #: CSP present but permissive: the header exists, the mitigation does not.
    "/csp-weak": (
        200,
        "<html><body>reports</body></html>",
        _without("Content-Security-Policy")
        + (("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"),),
    ),
    #: The retired XSS auditor header, kept for an old browser - and misread by
    #: everyone who kept it as protection.
    "/xss-protection": (
        200,
        "<html><body>legacy</body></html>",
        BASE + (("X-XSS-Protection", "1; mode=block"),),
    ),
    #: Policy shipped in report-only mode only: nothing is enforced.
    "/csp-report-only": (
        200,
        "<html><body>draft</body></html>",
        _without("Content-Security-Policy")
        + (("Content-Security-Policy-Report-Only", "default-src 'self'"),),
    ),
    #: A value no browser understands, so the protection silently does nothing.
    #: replace BASE's DENY rather than append: two XFO headers make the reader (and
    #: the rule) take the first one, which is still a valid DENY.
    "/xfo-invalid": (
        200,
        "<html><body>embed</body></html>",
        _without("X-Frame-Options") + (("X-Frame-Options", "ALLOWALL"),),
    ),
    #: Two policies: browsers intersect them, humans read the first one and stop.
    "/csp-double": (
        200,
        "<html><body>mirror</body></html>",
        _without("Content-Security-Policy")
        + (("Content-Security-Policy", "default-src 'self'"),
           ("Content-Security-Policy", "frame-ancestors 'none'")),
    ),
    #: Camera, microphone and geolocation handed to every origin.
    "/perm-star": (
        200,
        "<html><body>camera</body></html>",
        _without("Permissions-Policy")
        + (("Permissions-Policy", "camera=*, microphone=*, geolocation=()"),),
    ),
    #: data: in script-src means an injected data: URI still executes.
    "/csp-data": (
        200,
        "<html><body>charts</body></html>",
        _without("Content-Security-Policy")
        + (("Content-Security-Policy", "default-src 'self'; script-src 'self' data:"),),
    ),
    #: Inline styles are how CSS exfiltration and UI redressing start.
    "/csp-styles": (
        200,
        "<html><body>theme</body></html>",
        _without("Content-Security-Policy")
        + (("Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'"),),
    ),
    #: XFO refuses framing, CSP allows everyone: two headers that disagree.
    "/xfo-disagree": (
        200,
        "<html><body>frame</body></html>",
        _without("Content-Security-Policy")
        + (("Content-Security-Policy", "default-src 'self'; frame-ancestors *"),),
    ),
    #: No charset anywhere: the browser sniffs.
    "/no-charset": (
        200,
        "<html><body>archive</body></html>",
        _without("Content-Type") + (("Content-Type", "text/html"), ("Cache-Control", "no-store")),
    ),
    #: A Referrer-Policy token no browser defines, so no policy applies.
    "/referrer-odd": (
        200,
        "<html><body>referrer</body></html>",
        _without("Referrer-Policy") + (("Referrer-Policy", "sometimes"),),
    ),
    #: Unbalanced parentheses: browsers drop the whole policy.
    "/perm-broken": (
        200,
        "<html><body>sensors</body></html>",
        _without("Permissions-Policy") + (("Permissions-Policy", "camera, microphone=()"),),
    ),
    #: Header says utf-8, meta says iso-8859-1.
    "/charset-clash": (
        200,
        "<html><head><meta charset=\"iso-8859-1\"></head><body>legacy</body></html>",
        BASE,
    ),
    #: The Host header lands in a password-reset link: cache and reset poisoning.
    "/host-echo": (
        200,
        "<html><body><h1>reset</h1><p>a link was sent to you</p></body></html>",
        BASE,
    ),
    #: Both framing headers on one response: two components can disagree about
    #: where the body ends, which is what smuggling probes look for.
    "/te-cl": (
        200,
        "<html><body>proxy</body></html>",
        BASE + (("Transfer-Encoding", "identity"),),
    ),
    "/swagger-blocked": (200, "<html><body>api</body></html>", BASE),
    "/oauth/authorize": (200, "<html><body>authorization endpoint</body></html>", BASE),
    "/uploads/": (
        200,
        ("<html><head><title>Index of /uploads/</title></head><body>"
         "<h1>Index of /uploads/</h1>"
         '<a href="backup.zip">backup.zip</a> <a href="notes.txt">notes.txt</a>'
         "</body></html>"),
        BASE,
    ),
    "/csp-nonce-a": (
        200,
        "<html><body><h1>nonce a</h1></body></html>",
        tuple((k, v) for k, v in BASE if k.lower() != "content-security-policy")
        + (("Content-Security-Policy",
            "default-src 'self'; script-src 'nonce-LabStaticNonce2026'"),),
    ),
    "/csp-nonce-b": (
        200,
        "<html><body><h1>nonce b</h1></body></html>",
        tuple((k, v) for k, v in BASE if k.lower() != "content-security-policy")
        + (("Content-Security-Policy",
            "default-src 'self'; script-src 'nonce-LabStaticNonce2026'"),),
    ),
}

#: MTD-001 asks OPTIONS on the root; MTD-002 asks TRACE there as well.
OPTIONS_ROUTES: dict[str, tuple[int, tuple[tuple[str, str], ...]]] = {
    "/": (
        200,
        (
            ("Allow", "GET, HEAD, POST, TRACE"),
            ("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE"),
            ("Access-Control-Max-Age", "86400"),
        ),
    ),
}

#: A server that answers TRACE has Cross-Site Tracing enabled.
TRACE_ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, "TRACE / HTTP/1.1\nHost: 127.0.0.1\n", (("Content-Type", "message/http"),)),
}

#: A server that answers TRACE by echoing the request has Cross-Site Tracing on.
ECHO_TRACE = True


def handle(path: str, query: dict[str, list[str]], headers: dict[str, str]):
    """Reflect the caller's Origin for one route; echo Host for another."""
    #: The homepage builds its canonical link from the request's Host header, which
    #: is exactly the shape HST-001 (and cache poisoning) needs.
    if path == "/":
        host = {k.lower(): v for k, v in headers.items()}.get("host", "127.0.0.1")
        body = HOME.replace("<h1>configuration lab</h1>",
                            "<h1>configuration lab</h1><link rel=canonical href=\"http://"
                            + host + "/\">")
        return 200, body, BASE
    if path == "/host-echo":
        host = {k.lower(): v for k, v in headers.items()}.get("host", "127.0.0.1")
        body = ("<html><body><h1>reset</h1><p>link: http://" + host
                + "/reset?token=abc123</p></body></html>")
        return 200, body, BASE
    """Reflect the caller's Origin without declaring Vary."""
    if path == "/api/cache-echo":
        #: a default keeps the route answerable for the lab invariant, which asks
        #: every declared path once without headers
        forwarded = {k.lower(): v for k, v in headers.items()}.get("x-forwarded-host", "127.0.0.1")
        if not forwarded:
            return None
        body = "<html><body><p>host: " + forwarded + "</p></body></html>"
        return 200, body, BASE + (("Age", "12"), ("Cache-Control", "public, max-age=600"))
    if path == "/api/rates":
        origin = {k.lower(): v for k, v in headers.items()}.get("origin", "")
        if not origin:
            return None
        #: cacheable on purpose: a no-store response is correctly exempt, so the
        #: planted defect has to be one a shared cache may keep.
        return 200, '{"rate": 1.2}', (
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", origin),
            ("Cache-Control", "public, max-age=60"),
        )
    # -- 2026-12-13: the last eight checks that had no lab row -------------------
    # Each route removes exactly one protection, so a finding points at one decision.
    if path == "/weak":
        return 200, "<html><body><h1>weak headers</h1></body></html>", (HTML,)
    if path == "/banner":
        return 200, "<html><body>banner</body></html>", BASE + (
            ("Server", "Apache/2.4.1 (Ubuntu)"),
        )
    if path == "/null-origin":
        #: The rule requires null **and** credentials; a null without credentials is
        #: harmless, so the planted defect has to carry both or it is not a defect.
        return 200, '{"ok": true}', (
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", "null"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Cache-Control", "no-store"),
        )
    if path == "/wildcard-cred":
        return 200, '{"ok": true}', (
            ("Content-Type", "application/json"),
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Cache-Control", "no-store"),
        )
    if path == "/login-form":
        return 200, ("<html><body><form method=post action=/session>"
                     "<input name=user><input name=pass type=password>"
                     "<button>sign in</button></form></body></html>"), _without(
            "Cache-Control") + (("Cache-Control", "public, max-age=600"),)
    if path == "/wp-config.php.bak":
        return 200, ("<?php define('DB_NAME', 'wordpress');"
                     "define('DB_USER', 'wp_user');"
                     "define('DB_PASSWORD', 'S3cretLabPass');"), (
            ("Content-Type", "application/octet-stream"),
            ("Cache-Control", "no-store"),
        )
    return None


__all__ = ["DEFECTS", "ECHO_TRACE", "OPTIONS_ROUTES", "ROUTES", "handle"]
