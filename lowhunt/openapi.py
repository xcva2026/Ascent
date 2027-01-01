"""Read an OpenAPI or Swagger document and return what it says can be probed.

Why this exists. A published spec is the cheapest attack surface a target can
hand over: every path, every parameter, every request body shape, in a format
designed to be parsed. A crawler sees none of it - the endpoints are called by
JavaScript, and half of them are POST.

What is extracted is only what a scanner can act on:

    Spec(method, path, location, name, required)

where location is query | path | form | json | header. Nothing about schemas,
descriptions or servers: those are for a human reading the disclosure finding.

Two shapes are understood, because the world has both:

* OpenAPI 3 - parameters under each operation, request bodies under
  requestBody.content[*].schema;
* Swagger 2 - parameters under each operation, body shapes under
  parameters[in=body].schema and form fields under in=formData.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable

__all__ = ["Spec", "parse", "parse_text", "paths_of"]

#: How many rows one document may contribute. A large spec is not an invitation
#: to send ten thousand requests.
MAX_ROWS = 400

#: Request-body media types worth probing, best first.
JSON_TYPES = ("application/json", "application/*+json", "text/json")


@dataclass(frozen=True, slots=True)
class Spec:
    """One probeable parameter, as the document describes it."""

    method: str
    path: str
    location: str
    name: str
    required: bool = False

    @property
    def key(self) -> str:
        return self.method + " " + self.path + " " + self.location + ":" + self.name


def _properties(schema: Any) -> list[str]:
    """Top-level property names of a schema object, in declaration order."""
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    return [str(name) for name in properties if name][:20]


def _body_names(content: Any) -> list[str]:
    """Property names of the first JSON media type in a requestBody.content map."""
    if not isinstance(content, dict):
        return []
    for media in JSON_TYPES:
        block = content.get(media)
        if isinstance(block, dict):
            names = _properties(block.get("schema"))
            if names:
                return names
    for block in content.values():
        if isinstance(block, dict):
            names = _properties(block.get("schema"))
            if names:
                return names
    return []


def _operation_parameters(parameters: Any) -> Iterable[tuple[str, str, bool]]:
    """(location, name, required) for parameters declared on an operation."""
    for raw in parameters or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        where = str(raw.get("in") or "").strip().lower()
        if not name or not where:
            continue
        if where == "query":
            yield ("query", name, bool(raw.get("required")))
        elif where == "formdata":
            yield ("form", name, bool(raw.get("required")))
        elif where == "path":
            yield ("path", name, True)
        elif where == "header":
            yield ("header", name, bool(raw.get("required")))
        elif where == "body":
            for prop in _properties(raw.get("schema") or {}):
                yield ("json", prop, False)


def parse(document: object) -> list[Spec]:
    """Every probeable parameter in a parsed OpenAPI/Swagger document."""
    if not isinstance(document, dict):
        return []
    paths = document.get("paths")
    if not isinstance(paths, dict):
        return []
    out: list[Spec] = []
    seen: set[str] = set()

    def add(method: str, path: str, location: str, name: str, required: bool) -> None:
        if len(out) >= MAX_ROWS:
            return
        spec = Spec(method=method.upper(), path=path, location=location,
                    name=name, required=required)
        if spec.key in seen:
            return
        seen.add(spec.key)
        out.append(spec)

    for raw_path, item in paths.items():
        path = str(raw_path or "")
        if not path.startswith("/") or not isinstance(item, dict):
            continue
        shared = item.get("parameters")
        for method in ("get", "post", "put", "patch", "delete"):
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            for holder in (shared, operation.get("parameters")):
                for location, name, required in _operation_parameters(holder):
                    add(method, path, location, name, required)
            body = operation.get("requestBody")
            if isinstance(body, dict):
                for name in _body_names(body.get("content")):
                    add(method, path, "json", name, False)
    return out


def parse_text(text: str) -> list[Spec]:
    """Parse a document from its JSON text; an empty list when it is not JSON."""
    try:
        document = json.loads(text)
    except (TypeError, ValueError):
        return []
    return parse(document)


def paths_of(specs: Iterable[Spec]) -> dict[str, set[str]]:
    """path -> the methods worth sending, for a caller that only needs the map."""
    out: dict[str, set[str]] = {}
    for spec in specs:
        out.setdefault(spec.path, set()).add(spec.method)
    return out
