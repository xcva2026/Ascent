"""Exposure catalogue: the 45 handwritten rows, served from the catalogue itself.

WSTG has no chapter called EXP; this family is the project's own console catalogue
(Jenkins, Kibana, Grafana, ...), and it is generated from `exposure_catalog` on
purpose - the lab must drift exactly as fast as the catalogue does. Editing a row
there changes what this lab serves, with no second list to keep in sync.

Each route answers with the row's two literal markers. That is what the rule checks,
so a route that answers without them is a broken fixture, not a hard target.

Roadmap: served by tools/lab/run.py EXP.
Depends on: lab.defects, lowhunt.exposure_catalog._HANDWRITTEN.
Blocks: the per-family recall number for the console catalogue.
"""

from __future__ import annotations

from lab.defects import Defect
from lowhunt.exposure_catalog import _HANDWRITTEN

HTML = (("Content-Type", "text/html; charset=utf-8"),)

HOME = """<html><body><h1>exposure lab</h1>
<p>the console paths are probed directly, not crawled</p></body></html>"""


def _markers(row) -> list[str]:
    out: list[str] = []
    for raw in getattr(row, "markers", ()) or ():
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
        if text:
            out.append(text)
    return out


def _route(path: str) -> str:
    """A fragment is never sent to the server, so serve it from its base path.

    Two catalogue rows name ``/#/overview`` and ``/#/``; the request that arrives
    is just ``/``. Grouping by the part before the hash keeps those rows
    servable instead of silently unprovable.
    """
    return path.split("#", 1)[0] or "/"


#: path -> every marker any row wants on that path (rows may share a path)
_MARKERS: dict[str, list[str]] = {}
_PRODUCTS: dict[str, str] = {}
for _row in _HANDWRITTEN:
    bucket = _MARKERS.setdefault(_route(_row.path), [])
    for _marker in _markers(_row):
        if _marker not in bucket:
            bucket.append(_marker)
    _PRODUCTS.setdefault(_route(_row.path), getattr(_row, "product", "") or "console")


def _page(path: str) -> str:
    pieces = "".join("<p>" + item + "</p>" for item in _MARKERS.get(path, []))
    return "<html><body><h1>" + _PRODUCTS.get(path, "console") + "</h1>" + pieces + "</body></html>"


DEFECTS: tuple[Defect, ...] = tuple(
    Defect(
        id="LAB-EXP-%03d" % (index + 1),
        family="WSTG-EXP",
        path=row.path,
        expects=(row.id,),
        summary=(getattr(row, "product", "") or "console") + " console path is reachable",
        milestone="seeded",
    )
    for index, row in enumerate(_HANDWRITTEN)
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, HTML),
}
for _path in _MARKERS:
    ROUTES[_path] = (200, _page(_path), HTML)

DEFAULT_HEADERS: tuple[tuple[str, str], ...] = ()

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES"]
