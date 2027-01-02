"""WSTG-ERRH: error handling.

Three rows, each one response that says too much. The traces here deliberately omit
absolute paths so the path-disclosure row stays a separate, single-cause test - when
both fire from one body you cannot tell which rule regressed.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for ERRH.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE, HTML

HOME = """<html><body><h1>error lab</h1>
<ul>
<li><a href="/err-trace">orders</a></li>
<li><a href="/err-path">deploy notes</a></li>
<li><a href="/backup.php">legacy source</a></li>
<li><a href="/debug-page">diagnostics</a></li>
</ul></body></html>"""

#: A framework answering with its own innards. No absolute paths on purpose.
TRACE = (
    "<html><body><b>Fatal error</b>: Uncaught PDOException: "
    "SQLSTATE[HY000] [1045] Access denied for user 'app'@'localhost' "
    "Stack trace: #0 {main} thrown in item.php on line 31</body></html>"
)

#: A harmless page that happens to leak where the code lives. No error signature,
#: so the stack-trace rule must stay quiet here.
DEPLOY_NOTES = (
    "<html><body><h1>deploy notes</h1>"
    "<p>Release root: /var/www/html/app</p>"
    "<p>Restart via the usual unit after a deploy.</p></body></html>"
)

#: A handler that serves source instead of running it.
SOURCE = (
    "<?php\n"
    "$db = new PDO('mysql:host=127.0.0.1;dbname=app', 'app', 'hunter2');\n"
    "require_once(__DIR__ . '/lib.php');\n"
    "echo $db->query('select * from users')->fetchAll();\n"
)

DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-ERRH-001",
        family="WSTG-ERRH",
        path="/err-trace",
        expects=("LH-INF-001",),
        summary="500 page echoes the framework stack trace (no absolute paths)",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ERRH-002",
        family="WSTG-ERRH",
        path="/err-path",
        expects=("LH-INF-003",),
        summary="ordinary page names the deployment root /var/www/html/app",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ERRH-003",
        family="WSTG-ERRH",
        path="/backup.php",
        expects=("LH-INF-005",),
        summary=".php served as text: the source, not its output",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ERRH-004",
        family="WSTG-ERRH",
        path="/debug-page",
        expects=("LH-INF-019",),
        summary="a query flag switches on verbose diagnostics",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    "/err-trace": (500, TRACE, BASE),
    "/err-path": (200, DEPLOY_NOTES, BASE),
    "/backup.php": (
        200,
        SOURCE,
        (("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")),
    ),
    "/debug-page": (200, "<html><body><h1>diagnostics</h1><p>off</p></body></html>", BASE),
}


def handle(path: str, query: dict[str, list[str]]):
    """A production debug switch gated by a query parameter."""
    if path == "/debug-page" and any(k.lower() in ("debug", "_debug") for k in query):
        return (200,
                "<html><body><h1>diagnostics</h1><p>Traceback (most recent call last):"
                ' File "/srv/app/db.py", line 42, in load'
                " SELECT * FROM users WHERE id=1</p></body></html>",
                BASE)
    return None


__all__ = ["DEFECTS", "ROUTES", "handle"]
