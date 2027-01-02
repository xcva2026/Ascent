"""Tests for the eighteen API / client / server depth checks.

Pure helpers carry most of the boundary logic so they are tested directly; the
async checks that make real requests are exercised through a tiny fake context
that records the requests and returns canned responses. No socket is opened.
"""

from __future__ import annotations

import json
from urllib.parse import quote

import pytest

from lowhunt import compliance
from lowhunt.checks import api_depth, client_depth, server_depth, token_depth
from lowhunt.config import ScanConfig
from lowhunt.headers import Headers
from lowhunt.models import Observation
from lowhunt.registry import discover
from lowhunt.snapshot import RequestRecord, Snapshot

NEW_IDS = (
    "LH-API-002", "LH-API-003", "LH-GQL-005", "LH-GQL-006",
    "LH-OAU-003", "LH-OAU-004",
    "LH-CLT-001", "LH-CLT-002", "LH-CLT-003", "LH-CLT-004", "LH-CLT-005", "LH-CLT-006",
    "LH-EXPO-001", "LH-ATH-001", "LH-ATH-002", "LH-HDR-025", "LH-INF-019", "LH-FRM-004",
)


def snap(url: str, body: str = "", status: int = 200,
         headers: tuple[tuple[str, str], ...] = ()) -> Snapshot:
    return Snapshot(
        request=RequestRecord("GET", url),
        status=status,
        headers=Headers(headers),
        body=body.encode("utf-8"),
    )


def obs(url: str, body: str = "", *, inline_js: tuple[str, ...] = (),
        headers: tuple[tuple[str, str], ...] = (), forms: tuple = ()) -> Observation:
    return Observation(
        url=url,
        snapshot=snap(url, body, headers=headers),
        inline_js=inline_js,
        forms=forms,
    )


class FakeCtx:
    def __init__(self, responses: dict[str, Snapshot] | None = None,
                 *, auth: dict | None = None, aggressive: bool = False):
        self.responses = responses or {}
        self.config = ScanConfig(targets=["http://h/"], auth=auth or {},
                                 aggressive=aggressive)
        self.calls: list[tuple[str, str, dict]] = []
        self._claims: dict[str, int] = {}
        self._scratch: dict = {}

    @property
    def budget_left(self) -> int:
        return 1000

    @property
    def root(self) -> str:
        return "http://h/"

    def url(self, path: str) -> str:
        return path if path.startswith("http") else "http://h/" + path.lstrip("/")

    def claim(self, key: str, limit: int) -> bool:
        used = self._claims.get(key, 0)
        if used >= limit:
            return False
        self._claims[key] = used + 1
        return True

    def scratch(self, key: str, factory):
        if key not in self._scratch:
            self._scratch[key] = factory()
        return self._scratch[key]

    def fresh_token(self, prefix: str = "lhw") -> str:
        return "abcdef12"

    async def _answer(self, method: str, url: str, kwargs: dict) -> Snapshot | None:
        self.calls.append((method, url, kwargs))
        return self.responses.get((method, url))

    async def get(self, url: str, **kwargs):
        return await self._answer("GET", url, kwargs)

    async def post(self, url: str, **kwargs):
        return await self._answer("POST", url, kwargs)


def test_every_new_check_is_registered_with_metadata():
    metas = {m.id: m for m in discover()}
    for cid in NEW_IDS:
        assert cid in metas, cid
        assert metas[cid].cwe, cid
        assert metas[cid].remediation.strip(), cid
        assert metas[cid].summary.strip(), cid


@pytest.mark.parametrize("prefix,family", [
    ("CLT", "CLNT"), ("EXPO", "CONF"), ("ATH", "ATHN"),
])
def test_new_prefixes_map_into_wstg_compliance(prefix, family):
    assert compliance.family_for_check("LH-" + prefix + "-001") == family


# --------------------------------------------------------------------------- #
# client-side helpers
# --------------------------------------------------------------------------- #


def test_tabnabbing_links_detects_blank_without_opener():
    html = ('<a href="https://a.test" target="_blank">a</a>'
            '<a href="https://b.test" target="_blank" rel="noopener">b</a>'
            '<a href="https://c.test" target="_blank" rel="noreferrer">c</a>')
    hits = client_depth.tabnabbing_links(html)
    assert len(hits) == 1 and "a.test" in hits[0]


def test_wildcard_postmessage_only_matches_wildcard_target():
    scripts = ('window.parent.postMessage({ok:1}, "*");',
               'window.parent.postMessage({ok:1}, "https://app.test");')
    assert len(client_depth.wildcard_postmessage(scripts)) == 1


def test_clobbering_pairs_respects_declared_locals():
    html = '<form id="config"></form><input name="endpoint">'
    scripts = ('window.config.endpoint = "/admin";', 'var endpoint = "safe";')
    hits = client_depth.clobbering_pairs(html, scripts)
    assert len(hits) == 1 and "config" in hits[0]


def test_data_uri_and_javascript_uri_helpers():
    html = ('<a href="data:text/html,%3Cscript%3E">d</a>'
            '<iframe src="data:text/html,x"></iframe>'
            '<a href="javascript:void(0)">j</a>'
            '<form action="javascript:alert(1)"></form>')
    assert len(client_depth.data_uri_refs(html)) == 2
    assert len(client_depth.javascript_uris(html)) == 2


def test_document_domain_write_helper():
    assert len(client_depth.document_domain_writes(['document.domain = "example.test";'])) == 1
    assert not client_depth.document_domain_writes(['document.title = "hi";'])


def test_autocomplete_issues_allows_explicit_protection():
    html = ('<input type="password" name="p1">'
            '<input type="password" name="p2" autocomplete="off">'
            '<input type="password" name="p3" autocomplete="current-password">'
            '<input type="password" name="p4" autocomplete="on">')
    assert len(server_depth.autocomplete_issues(html)) == 2


# --------------------------------------------------------------------------- #
# server-side helpers
# --------------------------------------------------------------------------- #


def test_csp_nonces_reads_all_policies():
    headers = Headers((("Content-Security-Policy", "script-src 'nonce-Abcdef123456'"),))
    assert server_depth.csp_nonces(headers) == ["Abcdef123456"]


@pytest.mark.asyncio
async def test_directory_listing_requires_title_and_links():
    body = "<html><head><title>Index of /uploads/</title></head><body>" \
           '<a href="a.zip">a.zip</a></body></html>'
    hits = await server_depth.DirectoryListingCheck().run(FakeCtx(), obs("http://h/uploads/", body))
    assert len(hits) == 1
    assert hits[0].check_id == "LH-EXPO-001"
    assert not await server_depth.DirectoryListingCheck().run(
        FakeCtx(), obs("http://h/", "<html><title>Home</title></html>"))


@pytest.mark.asyncio
async def test_csp_nonce_reuse_fires_on_second_url_only():
    headers = (("Content-Security-Policy", "script-src 'nonce-LabStaticNonce2026'"),)
    ctx = FakeCtx()
    check = server_depth.CspNonceReuseCheck()
    first = await check.run(ctx, obs("http://h/a", headers=headers))
    second = await check.run(ctx, obs("http://h/b", headers=headers))
    assert not first
    assert len(second) == 1 and second[0].check_id == "LH-HDR-025"


@pytest.mark.asyncio
async def test_oauth_implicit_and_pkce_checks():
    url = ("http://h/oauth/authorize?response_type=token&client_id=web"
           "&redirect_uri=http%3A%2F%2Fh%2Fcallback&state=abc")
    hits = await api_depth.OAuthImplicitFlowCheck().run(FakeCtx(), obs(url))
    assert len(hits) == 1 and hits[0].check_id == "LH-OAU-003"
    assert not await api_depth.OAuthNoPkceCheck().run(FakeCtx(), obs(url))

    code_url = url.replace("response_type=token", "response_type=code")
    assert not await api_depth.OAuthImplicitFlowCheck().run(FakeCtx(), obs(code_url))
    hits = await api_depth.OAuthNoPkceCheck().run(FakeCtx(), obs(code_url))
    assert len(hits) == 1 and hits[0].check_id == "LH-OAU-004"
    assert not await api_depth.OAuthNoPkceCheck().run(FakeCtx(), obs(code_url + "&code_challenge=xyz"))


@pytest.mark.asyncio
async def test_graphql_batching_and_get_mutation():
    batch_url = "http://h/graphql"
    batch_body = '[{"query":"{__typename}"},{"query":"{__typename}"}]'
    ctx = FakeCtx({("POST", batch_url): snap(batch_url, '[{"data":{}},{"data":{}}]')})
    hits = await api_depth.GraphQLBatchingCheck().run(ctx, object())
    assert len(hits) == 1 and hits[0].check_id == "LH-GQL-005"
    assert ctx.calls[0][2]["data"] == batch_body

    mut_url = "http://h/graphql?query=" + quote("mutation{deleteUser(id:1){ok}}", safe="")
    ctx2 = FakeCtx({("GET", mut_url): snap(mut_url, '{"data":{"deleteUser":{"ok":true}}}')})
    hits = await api_depth.GraphQLGetMutationCheck().run(ctx2, object())
    assert len(hits) == 1 and hits[0].check_id == "LH-GQL-006"


@pytest.mark.asyncio
async def test_method_override_and_content_type_differential():
    url = "http://h/api/override"
    ctx = FakeCtx({
        ("POST", url): snap(url, '{"method":"POST","allowed":false}', status=405),
    })
    # The override header changes the canned response key, so emulate with a
    # custom context that inspects the header on the second call.
    class Ctx(FakeCtx):
        async def post(self, url, **kwargs):
            await self._answer("POST", url, kwargs)
            header = kwargs.get("headers", {}).get("X-HTTP-Method-Override", "")
            return snap(url, '{"method":"DELETE","deleted":true}' if header == "DELETE"
                        else '{"method":"POST","allowed":false}',
                        status=200 if header == "DELETE" else 405)
    hits = await api_depth.MethodOverrideCheck().run(Ctx(aggressive=True), object())
    assert len(hits) == 1 and hits[0].check_id == "LH-API-002"
    assert not await api_depth.MethodOverrideCheck().run(Ctx(aggressive=False), object())

    ct_url = "http://h/api/ct-diff"
    class CtCtx(FakeCtx):
        async def post(self, url, **kwargs):
            await self._answer("POST", url, kwargs)
            admin = "json" in kwargs.get("headers", {}).get("Content-Type", "")
            return snap(url, json.dumps({"admin": admin}))
    hits = await api_depth.ContentTypeDifferentialCheck().run(CtCtx(aggressive=True), object())
    assert len(hits) == 1 and hits[0].check_id == "LH-API-003"


@pytest.mark.asyncio
async def test_debug_parameter_check_requires_diagnostic_gain():
    base = "http://h/debug-page"
    probed = base + "?debug=1"
    ctx = FakeCtx({("GET", probed): snap(
        probed, "Traceback (most recent call last): File \"/srv/app/db.py\" "
                "SELECT * FROM users")})
    html_headers = (("Content-Type", "text/html; charset=utf-8"),)
    hits = await server_depth.DebugParameterCheck().run(
        ctx, obs(base, "<p>off</p>", headers=html_headers))
    assert len(hits) == 1 and hits[0].check_id == "LH-INF-019"
    assert not await server_depth.DebugParameterCheck().run(
        FakeCtx({("GET", probed): snap(probed, "<p>still off</p>")}),
        obs(base, "<p>off</p>", headers=html_headers))


JKU_TOKEN = (
    "eyJhbGciOiJSUzI1NiIsImprdSI6Imh0dHBzOi8va2V5cy5leGFtcGxlLnRlc3Qvandrcy5qc29uIn0"
    ".eyJzdWIiOiIxIiwiZXhwIjoxOTk5OTk5OTk5fQ.c2ln"
)
JWK_TOKEN = (
    "eyJhbGciOiJSUzI1NiIsImp3ayI6eyJrdHkiOiJSU0EiLCJuIjoiYWJjIiwiZSI6IkFRQUIifX0"
    ".eyJzdWIiOiIxIiwiZXhwIjoxOTk5OTk5OTk5fQ.c2ln"
)


@pytest.mark.asyncio
async def test_jwt_key_pointer_checks():
    hits = await token_depth.JwtRemoteKeyCheck().run(
        FakeCtx(), obs("http://h/jwt", f'<script>var t="{JKU_TOKEN}";</script>'))
    assert len(hits) == 1 and hits[0].check_id == "LH-TOK-005"
    assert not await token_depth.JwtRemoteKeyCheck().run(
        FakeCtx(), obs("http://h/jwt", f'<script>var t="{JWK_TOKEN}";</script>'))

    hits = await token_depth.JwtEmbeddedKeyCheck().run(
        FakeCtx(), obs("http://h/jwt", f'<script>var t="{JWK_TOKEN}";</script>'))
    assert len(hits) == 1 and hits[0].check_id == "LH-TOK-006"
    assert not await token_depth.JwtEmbeddedKeyCheck().run(
        FakeCtx(), obs("http://h/jwt", f'<script>var t="{JKU_TOKEN}";</script>'))


def test_prototype_pollution_helper_and_check():
    scripts = ('var p = new URLSearchParams(location.search);'
               ' Object.assign(target, Object.fromEntries(p));',)
    assert len(client_depth.prototype_pollution(scripts)) == 1
    assert not client_depth.prototype_pollution(("Object.assign({}, {a: 1});",))


@pytest.mark.asyncio
async def test_prototype_pollution_check():
    page = obs("http://h/proto", "<html></html>", inline_js=(
        'var p = new URLSearchParams(location.search); Object.assign(t, Object.fromEntries(p));',
    ))
    hits = await client_depth.PrototypePollutionCheck().run(FakeCtx(), page)
    assert len(hits) == 1 and hits[0].check_id == "LH-PROTO-002"


def test_window_open_helper_and_check():
    assert len(client_depth.window_open_from_location(
        ("window.open(location.hash.slice(1));",))) == 1
    assert not client_depth.window_open_from_location(("window.open('/docs');",))


@pytest.mark.asyncio
async def test_window_open_check_emits_lh_clt_007():
    page = obs("http://h/window", "<html></html>",
               inline_js=("var next = location.hash.slice(1); window.open(next);",))
    hits = await client_depth.WindowOpenFromLocationCheck().run(FakeCtx(), page)
    assert len(hits) == 1 and hits[0].check_id == "LH-CLT-007"
