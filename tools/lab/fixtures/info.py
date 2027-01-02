"""Information gathering: the rows that make a scan feel real in the first minute.

Everything here is a file that should not be public. Two of them are ordinary pages
(the app shell and a comment) and the rest are paths a real deployment forgets to
close - which is exactly why the catalogue exists.

The shapes are copied from the annotated lab (tools/recall_lab.py) where all of them
already fire, so a miss here means this harness is wrong, not the rule.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for INFO.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE, HTML

HOME = """<html><body><h1>site</h1>
<ul><li><a href="/app">app</a></li>
<li><a href="/comment">news</a></li>
<li><a href="/swagger/index.html">api</a></li>
<li><a href="/cname">dns note</a></li>
<li><a href="/comment-mail">contact</a></li>
<li><a href="/powered">status</a></li>
<li><a href="/globals">settings</a></li>
<li><a href="/console">ops</a></li>
<li><a href="/api/error">api error</a></li>
<li><a href="/versioned">build</a></li>
<li><a href="/profiler">debug</a></li></ul></body></html>"""

#: The shell page: inline config with a cloud key, and a script pointing at the bundle.
APP = """<html><body><h1>app</h1>
<script src="/app.js"></script>
<script>var cfg = {awsAccessKeyId: "AKIAZ7Q3XK2LMN4PQRST"};</script>
</body></html>"""

BUNDLE = "var cfg = {};\n//# sourceMappingURL=/app.js.map\n"

SOURCEMAP = '{"version":3,"file":"app.js","sources":["webpack:///src/app.js"],"mappings":"AAAA"}'

COMMENT = (
    "<html><body><h1>news</h1>hi\n"
    "<!-- TODO: remove dev creds admin/S3cret! -->"
    # no e-mail on purpose: that would also trip the comment-e-mail rule
    "</body></html>"
)

STATUS = (
    "<html><body><h1>Apache Server Status for 127.0.0.1</h1><dl>"
    "<dt>Server Version: Apache/2.4.54</dt><dt>Total Accesses: 12</dt></dl></body></html>"
)

SWAGGER = (
    '<html><body><div id="swagger-ui">Swagger UI</div>'
    '<script src="swagger-ui-bundle.js"></script></body></html>'
)


#: A machine-readable schema that names a parameter nothing links to. The route it
#: describes reflects the value back unescaped, which is what LH-DOC-003 proves:
#: the parameter exists only in the document, so a crawler never sees it.
SPEC = (
    '{"openapi":"3.0.0","info":{"title":"lab","version":"1"},"paths":{'
    '"/spec-echo":{"get":{"parameters":['
    '{"name":"msg","in":"query","required":true}]}}}}'
)

ECHO_PAGE = "<html><body><p>echo</p></body></html>"
GIT_CONFIG = "[core]\nrepositoryformatversion = 0\nbare = false\n"

DUMP = (
    "-- MySQL dump 10.13\nDROP TABLE IF EXISTS users;\n"
    "CREATE TABLE users (id int, name text);\n"
    "INSERT INTO users VALUES (1,'alice','$2y$10$abc');\n"
)

#: Expired and without a Contact: two independent faults in the one file RFC 9116
#: defines, which is why two rules read it.
SECURITY_TXT = "Expires: 2020-01-01T00:00:00Z\nPreferred-Languages: en\n"

DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-INFO-001",
        family="WSTG-INFO",
        path="/comment",
        expects=("LH-INF-004",),
        summary="HTML comment keeps a developer credential note",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-002",
        family="WSTG-INFO",
        path="/app.js.map",
        expects=("LH-INF-009",),
        summary="sourcemap published next to the bundle",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-003",
        family="WSTG-INFO",
        path="/server-status",
        expects=("LH-INF-010",),
        summary="Apache server-status left public",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-004",
        family="WSTG-INFO",
        path="/.well-known/security.txt",
        expects=("LH-INF-016",),
        summary="security.txt without a Contact field",
        milestone="seeded",
    ),
    #: The CNAME this host is given is in DNS_FIXTURE below; the runner hands it to
    #: the scan through LOWHUNT_DNS_FIXTURE, which is the only way a lab can have a
    #: dangling record without owning a domain.
    Defect(
        id="LAB-INFO-022",
        family="WSTG-INFO",
        path="/cname",
        expects=("LH-TAKE-001",),
        summary="the host is a CNAME to an unclaimed bucket",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-021",
        family="WSTG-INFO",
        path="/openapi.json",
        expects=("LH-DOC-003",),
        summary="schema names a parameter that reflects input unescaped",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-005",
        family="WSTG-INFO",
        path="/swagger/index.html",
        expects=("LH-DOC-001",),
        summary="API documentation site is public",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-006",
        family="WSTG-INFO",
        path="/.git/config",
        expects=("LH-GIT-001",),
        summary=".git directory readable (HEAD + config)",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-007",
        family="WSTG-INFO",
        path="/backup.sql",
        expects=("LH-DMP-001",),
        summary="database dump downloadable",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-011",
        family="WSTG-INFO",
        path="/globals",
        expects=("LH-SEC-002",),
        summary="window.__APP_CONFIG__ carries an api_key",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-012",
        family="WSTG-INFO",
        path="/console",
        expects=("LH-INF-002",),
        summary="debug console advertised in the page",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-013",
        family="WSTG-INFO",
        path="/actuator/env",
        expects=("LH-INF-011",),
        summary="Spring Actuator environment exposed",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-014",
        family="WSTG-INFO",
        path="/api/error",
        expects=("LH-INF-012",),
        summary="Python traceback inside a JSON body",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-015",
        family="WSTG-INFO",
        path="/versioned",
        expects=("LH-INF-013",),
        summary="framework version in X-AspNet-Version",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-016",
        family="WSTG-INFO",
        path="/profiler",
        expects=("LH-INF-015",),
        summary="profiler token handed out in a header",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-017",
        family="WSTG-INFO",
        path="/.well-known/security.txt",
        expects=("LH-INF-018",),
        summary="security.txt Expires is in the past",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-009",
        family="WSTG-INFO",
        path="/comment-mail",
        expects=("LH-INF-014",),
        summary="an e-mail address left in an HTML comment",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-010",
        family="WSTG-INFO",
        path="/powered",
        expects=("LH-INF-017",),
        summary="X-Powered-By names the runtime and its version",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-008",
        family="WSTG-INFO",
        path="/app",
        expects=("LH-SEC-001",),
        summary="cloud access key literal in the page source",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-023",
        family="WSTG-INFO",
        path="/api/tags",
        expects=("LH-AI-001",),
        summary="Ollama lists its local models without authentication",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-024",
        family="WSTG-INFO",
        path="/auth",
        expects=("LH-AI-002",),
        summary="Open WebUI login page and version endpoint answer without a session",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-025",
        family="WSTG-INFO",
        path="/config",
        expects=("LH-AI-003",),
        summary="Gradio exposes its component graph at /config",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-026",
        family="WSTG-INFO",
        path="/_stcore/health",
        expects=("LH-AI-004",),
        summary="Streamlit health and host-config endpoints answer",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-027",
        family="WSTG-INFO",
        path="/v1/models",
        expects=("LH-AI-005",),
        summary="OpenAI-compatible inference server lists models without a key",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-028",
        family="WSTG-INFO",
        path="/health/liveliness",
        expects=("LH-AI-006",),
        summary="LiteLLM proxy answers with its signature liveliness string",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-029",
        family="WSTG-INFO",
        path="/mcp",
        expects=("LH-AI-007",),
        summary="MCP initialize succeeds over HTTP without credentials",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-030",
        family="WSTG-INFO",
        path="/collections",
        expects=("LH-AI-008",),
        summary="Qdrant lists its collections without an API key",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-031",
        family="WSTG-INFO",
        path="/v1/meta",
        expects=("LH-AI-009",),
        summary="Weaviate exposes node metadata and version",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-032",
        family="WSTG-INFO",
        path="/api/v1/heartbeat",
        expects=("LH-AI-010",),
        summary="Chroma heartbeat answers without authentication",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-033",
        family="WSTG-INFO",
        path="/system_stats",
        expects=("LH-AI-011",),
        summary="ComfyUI exposes its system and device inventory",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-034",
        family="WSTG-INFO",
        path="/props",
        expects=("LH-AI-012",),
        summary="llama.cpp server properties answer without authentication",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-035",
        family="WSTG-INFO",
        path="/api/v1/model",
        expects=("LH-AI-013",),
        summary="text-generation-webui reports its loaded model without a key",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INFO-036",
        family="WSTG-INFO",
        path="/api/v1/chatflows",
        expects=("LH-AI-014",),
        summary="Flowise lists chatflows without authentication",
        milestone="seeded",
    ),
)

TEXT = ("Content-Type", "text/plain; charset=utf-8")

#: An address in a comment: harmless-looking, and exactly what a spammer or a
#: social engineer harvests. Separate page from the credential comment on purpose.
COMMENT_MAIL = (
    "<html><body><h1>contact</h1>"
    "<!-- reach the team at ops@lab.test -->"
    "</body></html>"
)
JSON = ("Content-Type", "application/json")
JS = ("Content-Type", "application/javascript")

#: every answer from this deployment carries the baseline set, 404s included
DEFAULT_HEADERS: tuple[tuple[str, str], ...] = BASE


#: The echo endpoint cannot be a static route: the rule sends a marker and needs it
#: returned verbatim. A family may answer for itself by defining handle().
def handle(path, query):
    if path == "/spec-echo":
        value = (query.get("msg") or [""])[0]
        return (200, "<html><body><p>echo: " + value + "</p></body></html>", BASE)
    return None
#: host -> CNAME for the takeover row. A real dangling record cannot exist in a
#: lab, so the answer is declared here and injected through the resolver seam.
DNS_FIXTURE = {"127.0.0.1": "old-assets.s3.amazonaws.com"}


ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    "/app": (200, APP, BASE),
    "/app.js": (200, BUNDLE, (JS, ("Cache-Control", "no-store"))),
    "/app.js.map": (200, SOURCEMAP, (JSON, ("Cache-Control", "no-store"))),
    "/comment": (200, COMMENT, BASE),
    "/comment-mail": (200, COMMENT_MAIL, BASE),
    "/powered": (200, "<html><body>status</body></html>", BASE + (("X-Powered-By", "PHP/7.4.3"),)),
    #: Front-end configuration with a live-looking key, parked on a window global.
    "/globals": (
        200,
        "<html><body><h1>settings</h1><script>"
        + "window.__APP_CONFIG__ = { api_key: " + chr(34) + "sk-live-9f3c2b7a" + chr(34)
        + ", region: " + chr(34) + "eu" + chr(34) + " };"
        + "</script></body></html>",
        BASE,
    ),
    "/server-status": (200, STATUS, BASE),
    "/swagger/index.html": (200, SWAGGER, BASE),
    #: A published schema naming a parameter no link points at (LH-DOC-003).
    "/openapi.json": (200, SPEC, (JSON, ("Cache-Control", "no-store"))),
    #: A page that documents the DNS state. The takeover row is about the target's
    #: CNAME, not this path, but a seeded row must answer something.
    "/cname": (200, "<html><body><h1>dns</h1><p>legacy bucket</p></body></html>", BASE),
    #: A debug console advertised in the page body.
    "/console": (
        200,
        "<html><body><h1>ops</h1><p>Werkzeug Debugger</p>"
        '<a href="/actuator/env">env</a></body></html>',
        BASE,
    ),
    #: Spring Actuator answering with its environment.
    "/actuator/env": (
        200,
        '{"activeProfiles": ["prod"], "propertySources": [{"name": "systemEnvironment"}]}',
        (("Content-Type", "application/json"), ("Cache-Control", "no-store")),
    ),
    #: A traceback inside a JSON envelope.
    "/api/error": (
        200,
        '{"error": "Traceback (most recent call last):\\n  File \\"/srv/app.py\\", line 12"}',
        (("Content-Type", "application/json"), ("Cache-Control", "no-store")),
    ),
    #: Framework version in a header nobody reads until it matters.
    "/versioned": (200, "<html><body>build</body></html>", BASE + (("X-AspNet-Version", "4.0.30319"),)),
    #: A profiler token that lets anyone open the debug panel.
    "/profiler": (200, "<html><body>debug</body></html>", BASE + (("X-Debug-Token", "8f3c2b71"),)),
    "/.git/config": (200, GIT_CONFIG, (TEXT, ("Cache-Control", "no-store"))),
    "/.git/HEAD": (200, "ref: refs/heads/main\n", (TEXT, ("Cache-Control", "no-store"))),
    "/backup.sql": (200, DUMP, (TEXT, ("Cache-Control", "no-store"))),
    "/.well-known/security.txt": (200, SECURITY_TXT, (TEXT, ("Cache-Control", "no-store"))),
    # -- AI infrastructure that answered without authentication (2027-01-02) ----
    "/api/tags": (
        200,
        '{"models":[{"name":"llama3:latest","model":"llama3:latest","size":4700000000}]}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/auth": (
        200,
        "<html><head><title>Open WebUI</title></head><body><h1>Open WebUI</h1>"
        "<form method=post action=/auth><input name=email><input type=password name=password>"
        "</form></body></html>",
        BASE,
    ),
    "/api/version": (200, '{"version":"0.5.7"}', (JSON, ("Cache-Control", "no-store"))),
    "/config": (
        200,
        '{"version":"4.44.1","components":[{"id":1,"type":"textbox"}],"dependencies":[]}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/_stcore/health": (200, "ok", (TEXT, ("Cache-Control", "no-store"))),
    "/_stcore/host-config": (
        200,
        '{"allowedOrigins":["http://localhost:8501"],"useExternalAuthToken":false}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/v1/models": (
        200,
        '{"object":"list","data":[{"id":"meta-llama/Llama-3.1-8B","object":"model"}]}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/health/liveliness": (200, "I'm alive!", (TEXT, ("Cache-Control", "no-store"))),
    "/collections": (
        200,
        '{"result":{"collections":[{"name":"docs"}]},"status":"ok"}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/v1/meta": (
        200,
        '{"hostname":"http://127.0.0.1:8080","version":"1.25.0","modules":{}}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/api/v1/heartbeat": (
        200,
        '{"nanosecond heartbeat":1767000000000000000}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/system_stats": (
        200,
        '{"system":{"os":"posix","comfyui_version":"0.3.10"},"devices":[{"name":"cuda:0"}]}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/props": (
        200,
        '{"default_generation_settings":{"n_ctx":4096},"total_slots":1,"model_path":"llama.gguf"}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/api/v1/model": (
        200,
        '{"result":"Llama-3.1-8B-Instruct"}',
        (JSON, ("Cache-Control", "no-store")),
    ),
    "/api/v1/chatflows": (
        200,
        '[{"id":"f1","name":"support-bot"}]',
        (JSON, ("Cache-Control", "no-store")),
    ),
}


def handle_post(path, form, raw="", headers=None):
    """The MCP endpoint answers a JSON-RPC initialize without asking who called."""
    if path != "/mcp":
        return None
    return (
        200,
        '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18",'
        '"serverInfo":{"name":"lab-mcp","version":"1.0"},"capabilities":{}}}',
        (JSON, ("Cache-Control", "no-store")),
    )


__all__ = ["DEFECTS", "DNS_FIXTURE", "ROUTES", "handle", "handle_post"]
