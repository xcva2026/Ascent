"""GraphQL: one endpoint, four disclosures.

All four rows are the same server answering the same URL - the difference is what it
answers *to*. That is why the handler dispatches on the query text instead of the
path: a lab with four separate endpoints would test routing, not GraphQL.

Two rows are GET-based (a query in the URL, which is the defect itself), one is a
POST introspection call, and one is the error-message hint that survives when
introspection is switched off.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for GQL.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE

DEFAULT_HEADERS = BASE

HOME = """<html><body><h1>api</h1>
<ul><li><a href="/graphql?query=%7B__typename%7D">try it</a></li></ul></body></html>"""

INTROSPECTION = (
    '{"data": {"__schema": {"queryType": {"name": "Query"},'
    ' "mutationType": {"name": "Mutation"},'
    ' "types": [{"name": "Query"}, {"name": "User"}, {"name": "Order"},'
    ' {"name": "Mutation"}]}}}'
)

TYPENAME = '{"data": {"__typename": "Query"}}'

SUGGESTION = (
    '{"errors": [{"message": "Cannot query field \"nosuchfield\" on type \"Query\".'
    ' Did you mean \"node\"?"}]}'
)

TYPE_META = '{"data": {"__type": {"name": "Query", "kind": "OBJECT"}}}'


def handle(path: str, query: dict[str, list[str]], headers: dict[str, str]):
    """Answer by query text, because that is the only thing the rules vary."""
    if path != "/graphql":
        return None
    text = (query.get("query") or [""])[0]
    if "mutation" in text:
        return 200, '{"data": {"deleteUser": {"ok": true}}}', (
            ("Content-Type", "application/json"),)
    if "__typename" in text:
        return 200, TYPENAME, (("Content-Type", "application/json"),)
    if "nosuchfield" in text:
        return 400, SUGGESTION, (("Content-Type", "application/json"),)
    if "__type" in text:
        return 200, TYPE_META, (("Content-Type", "application/json"),)
    return 200, '{"data": {"ok": true}}', (("Content-Type", "application/json"),)


def handle_post(path: str, form: dict[str, list[str]], raw: str = "",
                headers: dict[str, str] = None):
    """The introspection call arrives as a JSON body; batching answers an array."""
    if path != "/graphql":
        return None
    import json as _json
    try:
        parsed = _json.loads(raw or "")
    except ValueError:
        parsed = None
    if isinstance(parsed, list) and len(parsed) >= 2:
        return 200, '[{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}]', (
            ("Content-Type", "application/json"),)
    return 200, INTROSPECTION, (("Content-Type", "application/json"),)


DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-GQL-001",
        family="WSTG-APIT",
        path="/graphql",
        expects=("LH-GQL-001",),
        summary="introspection returns the whole schema",
        milestone="seeded",
    ),
    Defect(
        id="LAB-GQL-002",
        family="WSTG-APIT",
        path="/graphql?query=",
        expects=("LH-GQL-002",),
        summary="a query in the URL is answered with data",
        milestone="seeded",
    ),
    Defect(
        id="LAB-GQL-003",
        family="WSTG-APIT",
        path="/graphql?query=nosuchfield",
        expects=("LH-GQL-003",),
        summary="an invalid field returns a Did-you-mean hint",
        milestone="seeded",
    ),
    Defect(
        id="LAB-GQL-004",
        family="WSTG-APIT",
        path="/graphql?query=__type",
        expects=("LH-GQL-004",),
        summary="__type answers while introspection is nominally off",
        milestone="seeded",
    ),
    Defect(
        id="LAB-GQL-005",
        family="WSTG-APIT",
        path="/graphql",
        expects=("LH-GQL-005",),
        summary="a JSON array of operations is answered in one request",
        milestone="seeded",
    ),
    Defect(
        id="LAB-GQL-006",
        family="WSTG-APIT",
        path="/graphql?query=mutation",
        expects=("LH-GQL-006",),
        summary="a mutation executes from a GET query string",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES", "handle", "handle_post"]
