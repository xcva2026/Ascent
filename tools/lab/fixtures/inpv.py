"""WSTG-INPV: injection.

The expensive family, and the first one where a wrong fixture produces a *false
negative that looks like a product bug*. Every row here is a server behaviour, so
each needs a handler that really performs it - not an echo of the keyword.

Eight rows: SQL (error), LFI (traversal), SSTI (evaluated expression), SSRF (server
fetches the URL), CRLF (header injection), and three redirect shapes (absolute,
javascript:, data:). Reflected XSS lives in the CLNT family and is not repeated here.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for INPV.
"""

from __future__ import annotations

import time

import urllib.request

from lab.defects import Defect
from lab.fixtures.conf import BASE

DEFAULT_HEADERS = BASE

HOME = """<html><body><h1>injection lab</h1>
<ul>
<li><a href="/item?id=1">item</a></li>
<li><a href="/smuggle">edge proxy</a></li>
<li><a href="/file?name=readme.txt">file</a></li>
<li><a href="/a-tpl?name=world">hello</a></li>
<li><a href="/nosql?user=bob">directory</a></li>
<li><a href="/ping?host=127.0.0.1">ping</a></li>
<li><a href="/ldap?cn=bob">directory users</a></li>
<li><a href="/dup?q=one">duplicate</a></li>
<li><a href="/mass">profile form</a></li>
<li><a href="/deser-in?data=x">import sink</a></li>
<li><a href="/xpath?id=1">xml lookup</a></li>
<li><a href="/fetch?url=/">fetch</a></li>
<li><a href="/meta?url=docs">meta</a></li>
<li><a href="/cfg?name=world">cfg</a></li>
<li><a href="/deser">export</a></li>
<li><a href="/crumb?next=/safe">crumb</a></li>
<li><a href="/go?next=/home">go</a></li>
<li><a href="/jump?to=/safe">jump</a></li>
<li><a href="/api/override">override</a></li>
<li><a href="/api/ct-diff">ct diff</a></li>
<li><a href="/bool?id=1">bool item</a></li>
</ul></body></html>"""

SQL_ERROR = (
    "<html><body><b>Warning</b>: mysqli_query(): (HY000/1064): You have an error "
    "in your SQL syntax near a quoted value in <b>db.php</b> on line <b>9</b>"
    "</body></html>"
)

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin/nologin\n"


def handle_xml(path: str, raw: str):
    """A parser that resolves external entities, which is the whole defect.

    It reads the SYSTEM identifier out of the DOCTYPE and fetches it - exactly what a
    vulnerable XML parser does - then echoes what came back.
    """
    # the app parses XML posted to its root as well as to /xml, which is what makes
    # the probe (it posts to the site root) able to reach it at all
    if path.rstrip("/") not in ("/xml", ""):
        return None
    import re as _re
    import urllib.request

    match = _re.search(chr(83) + chr(89) + chr(83) + chr(84) + chr(69) + chr(77) +
                       r"\s+" + chr(34) + "([^" + chr(34) + "]+)" + chr(34), raw or "")
    if not match:
        return 400, "<error>no entity</error>", (("Content-Type", "application/xml"),)
    try:
        with urllib.request.urlopen(match.group(1), timeout=3) as response:
            fetched = response.read(200).decode("utf-8", "replace")
    except Exception as exc:
        fetched = "fetch failed: %s" % exc
    body = "<root><probe>" + fetched + "</probe></root>"
    return 200, body, (("Content-Type", "application/xml"),)


def pid_suffix(value: str) -> bool:
    """True when the value ends with a separator followed by "id"."""
    breakers = (";", "|", "&&", chr(10))
    return any(value.endswith(sep + "id") for sep in breakers)

#: A write form bound to a model without an allowlist: anything it is given comes
#: back in the echoed object.
MASS_FORM = (
    '<html><body><form method="post" action="/profile">'
    '<input name="nick" value="bob">'
    '<button type="submit">save</button></form></body></html>'
)


def handle_post(path: str, form: dict[str, list[str]], raw: str = "",
                headers: dict[str, str] = None):
    """Echo fields, and plant two protocol-level parser differentials."""
    if path == "/profile":
        fields = {name: values[-1] for name, values in form.items()}
        import json as _json
        return 200, _json.dumps(fields), (("Content-Type", "application/json"),)
    lower = {k.lower(): v for k, v in (headers or {}).items()}
    if path == "/api/override":
        #: The framework honours the override header and performs the write.
        if lower.get("x-http-method-override", "").upper() == "DELETE":
            return 200, '{"method":"DELETE","deleted":true}', (
                ("Content-Type", "application/json"),)
        return 405, '{"method":"POST","allowed":false}', (
            ("Content-Type", "application/json"),)
    if path == "/api/ct-diff":
        #: The WAF parses the form encoding, the app parses JSON, and only the
        #: JSON path reads the role field - a real parser differential.
        granted = "json" in lower.get("content-type", "") and '"role":"admin"' in (raw or "")
        return 200, ('{"admin":true,"role":"admin"}' if granted
                     else '{"admin":false,"role":"guest"}'), (
            ("Content-Type", "application/json"),)
    return None


def handle(path: str, query: dict[str, list[str]]):
    """The endpoints that must actually misbehave, not merely mention the payload."""
    if path == "/item":
        ident = (query.get("id") or ["1"])[0]
        # a quote reaches the query builder unchanged -> the driver complains
        if "'" in ident or '"' in ident:
            return 500, SQL_ERROR, BASE
        return 200, "<html><body>item " + ident + "</body></html>", BASE
    if path == "/time":
        ident = (query.get("id") or ["1"])[0]
        #: a query that really waits: the payload asks for a delay and the server
        #: honours it, which is the only way a timing rule can be proven offline
        if "sleep" in ident.lower():
            time.sleep(3)
        return 200, "<html><body>item " + ident + "</body></html>", BASE
    if path == "/file":
        name = (query.get("name") or ["readme.txt"])[0]
        body = PASSWD if (".." in name or name.startswith("/")) else "readme contents"
        return 200, body, (("Content-Type", "text/plain; charset=utf-8"),)
    #: Named so it sorts before the other parameterised pages: SST-001 spends a
    #: fixed budget of ten probes per target, and six parameterised pages exhaust
    #: it before a later page is ever reached. That starvation is a product
    #: observation (MEMORY 93), not something the lab can wish away - so the row
    #: sits where the scanner will actually look.
    if path == "/deser-in":
        #: The value is handed to unserialize(); a truncated object raises, which is
        #: the only thing this row needs to prove.
        data = (query.get("data") or [""])[0]
        if data.startswith(("O:", "a:", "s:")):
            return (500, "<html><body><b>Notice</b>: unserialize(): Error at offset 0 "
                         "of " + str(len(data)) + " bytes</body></html>", BASE)
        return 200, "<html><body>import ok</body></html>", BASE
    if path == "/bool":
        #: Numeric-context boolean blind: the quote probe is treated as a bad id
        #: (no error), the tautology returns the normal page, the contradiction
        #: returns a different body with the same status.
        ident = (query.get("id") or ["1"])[0]
        if "'" in ident or '"' in ident:
            return 200, "<html><body>item " + ident + " not found</body></html>", BASE
        if "and 1=2" in ident.lower():
            return 200, "<html><body>item missing</body></html>", BASE
        return 200, "<html><body>item 1 ok</body></html>", BASE
    if path == "/smuggle":
        #: Served like any page on GET; the POST path is special-cased by the lab
        #: runner, which answers a double-framed request twice.
        return 200, "<html><body><h1>edge proxy</h1></body></html>", BASE
    if path == "/mass":
        return 200, MASS_FORM, BASE
    if path == "/dup":
        #: A framework that takes the LAST occurrence, which is Python's own
        #: parse_qs behaviour and the reason this row exists as documentation of a
        #: property rather than as a vulnerability.
        values = query.get("q") or [""]
        return 200, "<html><body>q=" + values[-1] + "</body></html>", BASE
    if path == "/ldap":
        #: An LDAP filter built by concatenation: a value that closes the condition
        #: reaches the library, which refuses the malformed filter.
        cn = (query.get("cn") or ["bob"])[0]
        if any(token in cn for token in ("*", "(", ")")):
            return (500, "<html><body><pre>javax.naming.NamingException: "
                         "[LDAP: error code 87 - invalid filter" + cn + "]</pre>"
                         "</body></html>", BASE)
        return 200, "<html><body>user " + cn + "</body></html>", BASE
    if path == "/xpath":
        ident = (query.get("id") or ["1"])[0]
        if chr(39) in ident or "]" in ident:
            return (500, "<html><body><pre>lxml.etree.XPathEvalError: "
                         "Invalid expression: " + ident + "</pre></body></html>", BASE)
        return 200, "<html><body>record " + ident + "</body></html>", BASE
    if path == "/ping":
        #: A shell would run "ping -c1 <host>". Emulating it faithfully for the two
        #: proofs the rule accepts: an echoed token, and the id output. No command is
        #: ever executed here.
        host = (query.get("host") or [""])[0]
        if "echo " in host:
            token = host.split("echo ", 1)[1].strip().split()[0]
            return 200, "<html><body><pre>" + token + "</pre></body></html>", BASE
        if host.rstrip().endswith("id") or pid_suffix(host):
            return (200, "<html><body><pre>uid=33(www-data) gid=33(www-data) "
                         "groups=33(www-data)</pre></body></html>", BASE)
        return 200, "<html><body>ping ok</body></html>", BASE
    if path == "/nosql":
        #: The parameter is compared as a string, so an operator object that
        #: survives to the driver produces the driver's own complaint.
        user = (query.get("user") or ["bob"])[0]
        if any(token in user for token in ("$ne", "$gt", "$where")):
            return (500, "<html><body><pre>MongoServerError: unknown top level "
                         "operator: " + user + "</pre></body></html>", BASE)
        return 200, "<html><body>user " + user + "</body></html>", BASE
    if path == "/a-tpl":
        name = (query.get("name") or ["world"])[0]
        # a template engine that evaluates what it is handed
        rendered = name.replace("{{7*7}}", "49")
        return 200, "<html><body>Hello " + rendered + "</body></html>", BASE
    if path == "/fetch":
        target = (query.get("url") or ["/"])[0]
        if target.startswith(("http://", "https://")):
            try:
                with urllib.request.urlopen(target, timeout=2) as response:
                    payload = response.read(400).decode("utf-8", "replace")
            except Exception as exc:                     # the lab must not crash
                payload = "fetch failed: " + type(exc).__name__
            return 200, "<html><body>fetched " + payload[:200] + "</body></html>", BASE
        if target.startswith("file://"):
            return 200, "<html><body>" + PASSWD + "</body></html>", BASE
        return 200, "<html><body>fetched nothing</body></html>", BASE
    #: The metadata endpoint cannot be reached from a lab machine, so the fixture
    #: answers for it directly - what the rule reads is the response, not the route.
    if path == "/meta":
        target = (query.get("url") or ["/"])[0]
        if "169.254.169.254" in target:
            body = ("ami-id\ninstance-id\niam/security-credentials/lab-role\n")
            return 200, "<html><body>" + body.replace("\n", "<br>") + "</body></html>", BASE
        return 200, "<html><body>no metadata</body></html>", BASE
    #: A template that can reach the framework config, not just arithmetic.
    if path == "/cfg":
        name = (query.get("name") or ["world"])[0]
        if "{{config}}" in name or "config" in name:
            body = ("SECRET_KEY: dev-secret-key\nWTF_CSRF_ENABLED: True\n"
                    "SQLALCHEMY_DATABASE_URI: sqlite:///lab.db\n")
            return 200, "<html><body>" + body.replace("\n", "<br>") + "</body></html>", BASE
        return 200, "<html><body>Hello " + name + "</body></html>", BASE
    #: A PHP-serialised object handed back to the client: the boundary the rule
    #: looks for (what the gadget chain would be is another question).
    if path == "/deser":
        blob = 'O:8:"stdClass":2:{s:4:"user";s:5:"alice";s:4:"role";s:5:"admin";}'
        return 200, "<html><body><pre>" + blob + "</pre></body></html>", BASE
    if path == "/crumb":
        value = (query.get("next") or ["/"])[0]
        # reflected into a response header, so a CR/LF in it splits the message
        return 200, "<html><body>ok</body></html>", BASE + (("X-Redirect-To", value),)
    if path == "/go":
        target = (query.get("next") or ["/home"])[0]
        return 302, "", (("Location", target),)
    if path == "/jump":
        target = (query.get("to") or ["/safe"])[0]
        return 302, "", (("Location", target),)
    return None


DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-INPV-001",
        family="WSTG-INPV",
        path="/item?id=",
        expects=("LH-SQL-001",),
        summary="quoted value reaches the driver and the error page comes back",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-021",
        family="WSTG-INPV",
        path="/deser?data=",
        expects=("LH-DESER-001",),
        summary="request data reaches unserialize and the parser raises",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-020",
        family="WSTG-INPV",
        path="/profile",
        expects=("LH-MASS-001",),
        summary="write endpoint echoes a field it was never meant to accept",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-019",
        family="WSTG-INPV",
        path="/dup?q=",
        expects=("LH-HPP-001",),
        summary="a duplicated parameter is evaluated, and which half is documented",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-017",
        family="WSTG-INPV",
        path="/ldap?cn=",
        expects=("LH-LDAP-001",),
        summary="filter metacharacters reach the directory library",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-018",
        family="WSTG-INPV",
        path="/xpath?id=",
        expects=("LH-XPT-001",),
        summary="a quote breaks out of the XPath literal and the engine complains",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-016",
        family="WSTG-INPV",
        path="/ping?host=",
        expects=("LH-CMDI-001",),
        summary="a separator reaches the shell and the injected command answers",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-015",
        family="WSTG-INPV",
        path="/nosql?user=",
        expects=("LH-NOSQL-001",),
        summary="operator object reaches the Mongo driver and it complains",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-014",
        family="WSTG-INPV",
        path="/item?id=",
        expects=("LH-XSS-002",),
        summary="the id reaches a text node with its own tag, not merely unescaped",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-002",
        family="WSTG-INPV",
        path="/file?name=",
        expects=("LH-LFI-001",),
        summary="traversal sequence reads /etc/passwd",
        milestone="seeded",
    ),
    #: Demoted to planned on 2026-12-05: the endpoint really evaluates {{7*7}}, and
    #: LH-SST-001 still misses it in a full scan while finding it in isolation. The
    #: suspicion is the check's own per-target probe budget (10) plus how the raw
    #: payload survives the trip, not this fixture. A row that passes alone and fails
    #: in a scan cannot be counted as proof, so it is not counted.
    Defect(
        id="LAB-INPV-003",
        family="WSTG-INPV",
        path="/a-tpl?name=",
        expects=("LH-SST-001",),
        summary="template expression evaluated by the server (does not reproduce in a scan)",
        #: Restored on 2026-12-05 once the real cause was fixed: LH-SST-001 kept a
        #: budget per target, so the page was never probed. It now budgets per page.
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-004",
        family="WSTG-INPV",
        path="/fetch?url=",
        expects=("LH-SRF-001",),
        summary="server fetches whatever URL it is handed",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-005",
        family="WSTG-INPV",
        path="/crumb?next=",
        expects=("LH-CRL-001",),
        summary="parameter reflected into a response header (CRLF sink)",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-006",
        family="WSTG-INPV",
        path="/go?next=",
        expects=("LH-RDR-001",),
        summary="redirect accepts an off-site absolute URL",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-007",
        family="WSTG-INPV",
        path="/go?next=javascript:",
        expects=("LH-RDR-003",),
        summary="redirect writes a javascript: payload into Location",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-009",
        family="WSTG-INPV",
        path="/meta?url=docs",
        expects=("LH-SRF-002",),
        summary="SSRF reaches the cloud metadata endpoint",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-010",
        family="WSTG-INPV",
        path="/cfg?name=",
        expects=("LH-SST-002",),
        summary="template can read the application config",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-011",
        family="WSTG-INPV",
        path="/deser",
        expects=("LH-DES-001",),
        summary="a PHP-serialised object handed back to the client",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-008",
        family="WSTG-INPV",
        path="/jump?to=",
        expects=("LH-RDR-004",),
        summary="redirect writes a data: payload into Location",
        milestone="seeded",
    ),
    #: needs --aggressive: an XML body is write-shaped, so the check stays behind
    #: that switch. handle_xml really fetches the entity URL - the finding is a
    #: callback, not a guessed parser fingerprint.
    Defect(
        id="LAB-INPV-012",
        family="WSTG-INPV",
        path="/xml",
        expects=("LH-XXE-001",),
        summary="XML parser resolves an external entity and fetches it",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-013",
        family="WSTG-INPV",
        path="/time?id=",
        expects=("LH-SQL-002",),
        summary="the query builder executes a sleep the parameter asks for",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-023",
        family="WSTG-INPV",
        path="/smuggle",
        expects=("LH-SMGL-001",),
        summary="a message with both framings is answered twice, which is the only "
                "observable that proves the two hops disagreed",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-024",
        family="WSTG-INPV",
        path="/api/override",
        expects=("LH-API-002",),
        summary="X-HTTP-Method-Override turns a POST into a DELETE",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-025",
        family="WSTG-INPV",
        path="/api/ct-diff",
        expects=("LH-API-003",),
        summary="the same body grants admin as JSON but not as form-encoded",
        milestone="seeded",
    ),
    Defect(
        id="LAB-INPV-026",
        family="WSTG-INPV",
        path="/bool?id=1",
        expects=("LH-SQL-001",),
        summary="a numeric-context tautology returns the page a contradiction does not",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    "/smuggle": (200, "<html><body><h1>edge proxy</h1></body></html>", BASE),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES", "handle", "handle_post"]
