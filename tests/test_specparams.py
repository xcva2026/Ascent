"""The spec reader and the check that probes what it names."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, unquote, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.specparams import MAX_PROBES, SpecParameterReflectionCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Severity, Target
from lowhunt.openapi import MAX_ROWS, Spec, parse, parse_text, paths_of
from lowhunt.scope import Scope

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/reflect": {"get": {"parameters": [
            {"name": "msg", "in": "query", "required": True},
        ]}},
        "/escaped": {"get": {"parameters": [{"name": "msg", "in": "query"}]}},
        "/api/echo": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"properties": {"note": {}}},
        }}}}},
    },
}


def make_ctx(handler) -> CheckContext:
    target = Target.parse("http://example.com")
    return CheckContext(
        ScanConfig(targets=[target.url], rate=0),
        FakeTransport(handler),  # type: ignore[arg-type]
        target,
        Scope.from_target(target),
    )


def _spec_handler(url: str, kw: dict) -> object:
    if url.endswith("/openapi.json"):
        return make_snapshot(url, body=json.dumps(SPEC),
                             headers={"Content-Type": "application/json"})
    if "/reflect" in url:
        value = unquote(parse_qs(urlsplit(url).query).get("msg", [""])[0])
        return make_snapshot(url, body="<p>echo: " + value + "</p>")
    if "/escaped" in url:
        value = unquote(parse_qs(urlsplit(url).query).get("msg", [""])[0])
        safe = value.replace("<", "&lt;").replace(">", "&gt;")
        return make_snapshot(url, body="<p>echo: " + safe + "</p>")
    if "/api/echo" in url:
        return make_snapshot(url, body=str(kw.get("data") or ""),
                             headers={"Content-Type": "application/json"})
    return make_snapshot(url, status=404, body="nope")


def scan_check(handler=_spec_handler):
    ctx = make_ctx(handler)
    target = Target.parse("http://example.com")
    return run(SpecParameterReflectionCheck().run(ctx, target)), ctx


# -- the reader ------------------------------------------------------------- #


def test_reads_openapi3_query_and_json_body_parameters() -> None:
    rows = parse(SPEC)
    assert Spec("GET", "/reflect", "query", "msg", True) in rows
    assert Spec("POST", "/api/echo", "json", "note", False) in rows


def test_reads_swagger2_body_and_formdata_parameters() -> None:
    document = {"swagger": "2.0", "paths": {"/upload": {"post": {
        "parameters": [
            {"name": "avatar", "in": "formData"},
            {"name": "meta", "in": "body", "schema": {"properties": {"title": {}}}},
        ]}}}}
    rows = parse(document)
    assert Spec("POST", "/upload", "form", "avatar", False) in rows
    assert Spec("POST", "/upload", "json", "title", False) in rows


def test_ignores_documents_without_paths() -> None:
    assert parse({"openapi": "3.0.0"}) == []
    assert parse({"paths": "not-a-map"}) == []
    assert parse_text("not json") == []
    assert parse_text("[1, 2]") == []


def test_deduplicates_the_same_parameter_declared_twice() -> None:
    document = {"openapi": "3.0.0", "paths": {"/a": {"get": {
        "parameters": [{"name": "q", "in": "query"}, {"name": "q", "in": "query"}],
        "requestBody": {"content": {"application/json": {
            "schema": {"properties": {"q": {}}}}}},
    }}}}
    rows = parse(document)
    assert len(rows) == 2                   # query q once, json q once


def test_caps_how_many_rows_one_document_may_contribute() -> None:
    paths = {"/p%d" % i: {"get": {"parameters": [{"name": "q", "in": "query"}]}}
             for i in range(600)}
    assert len(parse({"openapi": "3.0.0", "paths": paths})) == MAX_ROWS


def test_path_map_groups_methods() -> None:
    grouped = paths_of([Spec("GET", "/a", "query", "x"), Spec("POST", "/a", "json", "y")])
    assert grouped == {"/a": {"GET", "POST"}}


# -- the check -------------------------------------------------------------- #


def test_reports_a_reflected_query_parameter() -> None:
    findings, _ = scan_check()
    titles = [f.title for f in findings]
    assert any("msg" in t for t in titles), titles
    assert all(f.check_id == "LH-DOC-003" for f in findings)
    assert all(f.severity is Severity.LOW for f in findings)
    assert all(f.confidence is Confidence.CONFIRMED for f in findings)


def test_reports_a_reflected_json_body_parameter() -> None:
    findings, _ = scan_check()
    assert any("note" in f.title for f in findings), [f.title for f in findings]


def test_an_escaping_endpoint_is_not_reported() -> None:
    def handler(url: str, kw: dict) -> object:
        if url.endswith("/openapi.json"):
            document = {"openapi": "3.0.0", "paths": {"/escaped": {"get": {
                "parameters": [{"name": "msg", "in": "query"}]}}}}
            return make_snapshot(url, body=json.dumps(document),
                                 headers={"Content-Type": "application/json"})
        return make_snapshot(url, body="<p>echo: &lt;lhm&gt;</p>")

    findings, _ = scan_check(handler)
    assert findings == []


def test_no_published_spec_means_no_probes() -> None:
    findings, ctx = scan_check(lambda url, kw: make_snapshot(url, status=404, body="nope"))
    assert findings == []
    assert ctx.transport.budget_left > 0


def test_a_path_parameter_alone_is_not_probed() -> None:
    seen: list[str] = []

    def handler(url: str, kw: dict) -> object:
        seen.append(url)
        if url.endswith("/openapi.json"):
            document = {"openapi": "3.0.0", "paths": {"/users/{id}": {"get": {
                "parameters": [{"name": "id", "in": "path"}]}}}}
            return make_snapshot(url, body=json.dumps(document),
                                 headers={"Content-Type": "application/json"})
        return make_snapshot(url, status=404, body="nope")

    findings, _ = scan_check(handler)
    assert findings == []
    assert seen[-1].endswith("/openapi.json")     # nothing else was requested


def test_probe_count_is_bounded() -> None:
    document = {"openapi": "3.0.0", "paths": {
        "/p%d" % i: {"get": {"parameters": [{"name": "q", "in": "query"}]}}
        for i in range(40)
    }}
    counter = {"n": 0}

    def handler(url: str, kw: dict) -> object:
        if url.endswith("/openapi.json"):
            return make_snapshot(url, body=json.dumps(document),
                                 headers={"Content-Type": "application/json"})
        counter["n"] += 1
        return make_snapshot(url, body="<p>nothing</p>")

    findings, _ = scan_check(handler)
    assert findings == []
    assert counter["n"] == MAX_PROBES
