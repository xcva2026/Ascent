"""AI and LLM infrastructure left open on the web.

Local model servers, chat front-ends, vector databases and MCP gateways are
deployed far more often than they are authenticated. Each probe asks one
well-known endpoint for the answer only that product gives: a JSON shape or a
signature string, never a bare path match. A 404, a login page or an HTML
error is not a finding.

The set covers the services that show up most in 2026 exposure reports:
Ollama, Open WebUI, Gradio, Streamlit, vLLM / OpenAI-compatible servers,
LiteLLM, MCP over HTTP, Qdrant, Weaviate, Chroma and ComfyUI.
"""

from __future__ import annotations

import json
from typing import Any, Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

_MCP_INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "lowhunt", "version": "1.0"},
    },
}


def _json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _obj(text: str) -> dict | None:
    value = _json(text)
    return value if isinstance(value, dict) else None


def _snippet(snap, limit: int = 300) -> str:
    return snap.text(limit) if snap is not None else ""


@register
class OllamaExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-001", name="Ollama API exposed without authentication",
        severity=Severity.HIGH,
        summary=("`/api/tags` returned the local model list. An unauthenticated Ollama "
                 "daemon lets anyone list, pull, delete and run models on the host, "
                 "which is free compute and a path to reading files through crafted "
                 "model names."),
        remediation=("Bind Ollama to 127.0.0.1, or put it behind an authenticating "
                     "reverse proxy. Set OLLAMA_HOST to loopback and never expose "
                     "11434 to the internet."),
        cwe=("CWE-306", "CWE-284"), owasp=("A01:2021", "A05:2021"),
        tags=("ai", "exposure", "misconfig"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("api/tags")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        models = doc.get("models") if doc else None
        if not isinstance(models, list) or not models:
            # An empty "models" list is too easy to hit by accident on an unrelated
            # JSON API; a real Ollama with zero models still answers, but staying
            # quiet here costs little and keeps the rule about *model* access.
            return []
        names = [str(m.get("name") or m.get("model") or "") for m in models if isinstance(m, dict)]
        if not names:
            return []
        return [self.finding(
            url=url,
            summary="Ollama answers /api/tags with " + str(len(models)) + " model(s).",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=_snippet(snap),
                matched=tuple(name for name in names[:8] if name),
            ),
            slot="ollama-api",
        )]


@register
class OpenWebuiExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-002", name="Open WebUI chat front-end exposed",
        severity=Severity.MEDIUM,
        summary=("The host serves an Open WebUI instance whose `/auth` page and "
                 "`/api/version` endpoint answer without a session. Default or open "
                 "sign-ups give visitors a chat interface wired to the server's models "
                 "and any configured API keys."),
        remediation=("Require authentication and disable open sign-up; keep the UI "
                     "behind SSO or a VPN rather than the public internet."),
        cwe=("CWE-306", "CWE-284"), owasp=("A01:2021",),
        tags=("ai", "exposure", "misconfig"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        page = await ctx.get(ctx.url("auth"))
        version = await ctx.get(ctx.url("api/version"))
        if page is None or page.error or version is None or version.error:
            return []
        body = page.text(60_000).lower()
        doc = _obj(version.text(4_000))
        if "open webui" not in body or not doc or "version" not in doc:
            return []
        return [self.finding(
            url=ctx.url("auth"),
            summary="Open WebUI front-end is reachable (version " + str(doc.get("version")) + ").",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=page.request.render(),
                response=_snippet(version, 200),
                matched=("Open WebUI", "version=" + str(doc.get("version"))),
            ),
            slot="open-webui",
        )]


@register
class GradioExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-003", name="Gradio application exposed without authentication",
        severity=Severity.MEDIUM,
        summary=("`/config` returned a Gradio component graph. The app's inference "
                 "endpoints are callable by anyone who can load the page, including "
                 "any file upload or GPU-heavy function it wraps."),
        remediation=("Add Gradio authentication (`auth=` / `auth_message=`), or place "
                     "the app behind an SSO proxy and rate-limit its API routes."),
        cwe=("CWE-306",), owasp=("A01:2021",), tags=("ai", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("config")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        if not doc:
            return []
        components = doc.get("components")
        if not isinstance(components, list) or not isinstance(doc.get("dependencies"), list):
            return []
        return [self.finding(
            url=url,
            summary="Gradio /config lists " + str(len(components)) + " component(s).",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=_snippet(snap),
                matched=("components", "dependencies"),
            ),
            slot="gradio-config",
        )]


@register
class StreamlitExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-004", name="Streamlit application exposed",
        severity=Severity.LOW,
        summary=("The host answers Streamlit's health and host-config endpoints. The "
                 "data app behind them is reachable without a login, and its host "
                 "configuration often lists internal origins and auth settings."),
        remediation=("Require authentication in the app or put it behind an SSO proxy; "
                     "restrict the exposed origins in Streamlit's server configuration."),
        cwe=("CWE-306",), owasp=("A01:2021",), tags=("ai", "exposure"), cost=2,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        health = await ctx.get(ctx.url("_stcore/health"))
        config = await ctx.get(ctx.url("_stcore/host-config"))
        if health is None or health.error or config is None or config.error:
            return []
        if health.text(200).strip().lower() != "ok":
            return []
        doc = _obj(config.text(20_000))
        if not doc or "allowedOrigins" not in doc:
            return []
        return [self.finding(
            url=ctx.url("_stcore/host-config"),
            summary="Streamlit health and host-config endpoints answer without a session.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=config.request.render(),
                response=_snippet(config, 200),
                matched=("ok", "allowedOrigins"),
            ),
            slot="streamlit",
        )]


@register
class OpenAiCompatibleExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-005", name="OpenAI-compatible inference server exposed",
        severity=Severity.HIGH,
        summary=("`/v1/models` returned a model list in OpenAI's API shape. The "
                 "inference endpoint accepts requests from anyone, so the host pays "
                 "for every call and the model can be used for arbitrary generation."),
        remediation=("Require an API key on every route (vLLM --api-key, LiteLLM "
                     "master key), bind the server to loopback, and put a gateway "
                     "with quotas in front of it."),
        cwe=("CWE-306", "CWE-284"), owasp=("A01:2021", "A05:2021"),
        tags=("ai", "api", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("v1/models")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        if not doc or doc.get("object") != "list" or not isinstance(doc.get("data"), list):
            return []
        models = [str(item.get("id")) for item in doc["data"]
                  if isinstance(item, dict) and item.get("id")]
        if not models:
            return []
        return [self.finding(
            url=url,
            summary="Inference API lists " + str(len(models)) + " model(s) without auth.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=_snippet(snap),
                matched=tuple(models[:8]),
            ),
            slot="openai-models",
        )]


@register
class LiteLlmExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-006", name="LiteLLM proxy exposed",
        severity=Severity.MEDIUM,
        summary=("`/health/liveliness` answered with LiteLLM's signature string. The "
                 "proxy fans out to every upstream provider key it holds, so an open "
                 "one is a free gateway to the operator's model accounts."),
        remediation=("Set a master key and require it on every route; bind the proxy "
                     "to an internal network and add per-key budgets."),
        cwe=("CWE-306",), owasp=("A01:2021",), tags=("ai", "api", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("health/liveliness")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        if "i'm alive" not in snap.text(500).lower():
            return []
        return [self.finding(
            url=url,
            summary="LiteLLM liveliness endpoint answers without a key.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=_snippet(snap, 120)),
            slot="litellm-health",
        )]


@register
class McpHttpExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-007", name="MCP server reachable over HTTP without authentication",
        severity=Severity.HIGH,
        summary=("A JSON-RPC `initialize` sent to `/mcp` came back with an MCP "
                 "protocol version and server info. An open MCP endpoint lets any "
                 "client list and call the server's tools, which often read files, "
                 "query databases or run commands on the host."),
        remediation=("Require an authorization header or OAuth on the MCP transport, "
                     "bind it to localhost, and restrict the exposed tool set to the "
                     "minimum the client needs."),
        cwe=("CWE-306", "CWE-862"), owasp=("A01:2021", "A04:2021"),
        tags=("ai", "mcp", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("mcp")
        snap = await ctx.post(
            url, data=json.dumps(_MCP_INIT),
            headers={"Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream"},
        )
        if snap is None or snap.error:
            return []
        body = snap.text(20_000)
        doc = _obj(body)
        if not doc or doc.get("jsonrpc") != "2.0" or not isinstance(doc.get("result"), dict):
            return []
        result = doc["result"]
        if "protocolVersion" not in result and "serverInfo" not in result:
            return []
        return [self.finding(
            url=url,
            summary="MCP initialize succeeded: protocol " + str(result.get("protocolVersion")),
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=body[:300],
                matched=("jsonrpc", "protocolVersion"),
            ),
            slot="mcp-http",
        )]


@register
class QdrantExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-008", name="Qdrant vector database exposed",
        severity=Severity.MEDIUM,
        summary=("`/collections` returned Qdrant's collection list. The database "
                 "holds the embeddings and payloads of every indexed document, which "
                 "is frequently the raw text the assistant was built from."),
        remediation=("Enable Qdrant's API key (`service.api_key`), bind it to a "
                     "private interface, and restrict the dashboard port."),
        cwe=("CWE-306", "CWE-200"), owasp=("A01:2021",), tags=("ai", "datastore", "exposure"),
        cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("collections")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        if not doc or doc.get("status") != "ok":
            return []
        result = doc.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("collections"), list):
            return []
        names = [str(c.get("name")) for c in result["collections"] if isinstance(c, dict)]
        return [self.finding(
            url=url,
            summary="Qdrant lists " + str(len(names)) + " collection(s) without auth.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=_snippet(snap),
                matched=tuple(names[:8]),
            ),
            slot="qdrant",
        )]


@register
class WeaviateExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-009", name="Weaviate vector database exposed",
        severity=Severity.MEDIUM,
        summary=("`/v1/meta` returned Weaviate's node metadata. An open instance "
                 "exposes the schema and object API, so stored vectors and their "
                 "source payloads can be read and modified."),
        remediation=("Enable API key or OIDC authentication, bind to a private "
                     "network and keep the management port closed."),
        cwe=("CWE-306", "CWE-200"), owasp=("A01:2021",), tags=("ai", "datastore", "exposure"),
        cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("v1/meta")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        if not doc or "hostname" not in doc or "version" not in doc:
            return []
        if "weaviate" not in json.dumps(doc).lower() and "modules" not in doc:
            return []
        return [self.finding(
            url=url,
            summary="Weaviate metadata is reachable (version " + str(doc.get("version")) + ").",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=_snippet(snap),
                matched=("hostname", "version"),
            ),
            slot="weaviate-meta",
        )]


@register
class ChromaExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-010", name="Chroma vector database exposed",
        severity=Severity.MEDIUM,
        summary=("`/api/v1/heartbeat` answered with Chroma's nanosecond heartbeat. "
                 "The vector store's collections and documents are readable through "
                 "the same unauthenticated API."),
        remediation=("Enable Chroma's token authentication, bind it to localhost and "
                     "front it with an authenticated proxy."),
        cwe=("CWE-306", "CWE-200"), owasp=("A01:2021",), tags=("ai", "datastore", "exposure"),
        cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("api/v1/heartbeat")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(20_000))
        if not doc or "nanosecond heartbeat" not in doc:
            return []
        return [self.finding(
            url=url,
            summary="Chroma heartbeat answers without authentication.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=_snippet(snap, 160)),
            slot="chroma-heartbeat",
        )]


@register
class LlamaCppExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-012", name="llama.cpp server exposed", severity=Severity.MEDIUM,
        summary=("`/props` returned llama.cpp's server properties, including the "
                 "default generation settings. The server accepts completion requests "
                 "from anyone and often runs with file access for model loading."),
        remediation=("Start llama-server with `--api-key`, bind it to 127.0.0.1 and "
                     "put an authenticating proxy in front of it."),
        cwe=("CWE-306",), owasp=("A01:2021",), tags=("ai", "api", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("props")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        if not doc:
            return []
        if "default_generation_settings" not in doc and "total_slots" not in doc:
            return []
        return [self.finding(
            url=url,
            summary="llama.cpp server properties answer without authentication.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=_snippet(snap),
                              matched=("default_generation_settings",)),
            slot="llama-cpp-props",
        )]


@register
class TextGenerationWebuiExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-013", name="text-generation-webui API exposed",
        severity=Severity.MEDIUM,
        summary=("`/api/v1/model` returned the loaded model name in oobabooga's API "
                 "shape. The API can switch models and run completions without a key, "
                 "and its file endpoints read from the host."),
        remediation=("Enable `--api-key` on the API, keep the interface on loopback "
                     "and disable the file-management extensions in production."),
        cwe=("CWE-306",), owasp=("A01:2021",), tags=("ai", "api", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("api/v1/model")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(20_000))
        if not doc or not isinstance(doc.get("result"), str) or not doc.get("result"):
            return []
        return [self.finding(
            url=url,
            summary="text-generation-webui reports model " + doc["result"][:80],
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=_snippet(snap, 160),
                              matched=("result",)),
            slot="textgen-model",
        )]


@register
class FlowiseExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-014", name="Flowise chatflow API exposed", severity=Severity.MEDIUM,
        summary=("`/api/v1/chatflows` returned the list of configured chatflows. An "
                 "unauthenticated Flowise instance lets anyone read flow definitions - "
                 "including embedded API keys - and invoke the flows."),
        remediation=("Set FLOWISE_USERNAME and FLOWISE_PASSWORD, bind Flowise to a "
                     "private network and rotate any key stored in a flow."),
        cwe=("CWE-306", "CWE-200"), owasp=("A01:2021",), tags=("ai", "api", "exposure"),
        cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("api/v1/chatflows")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _json(snap.text(200_000))
        if not isinstance(doc, list) or not doc:
            return []
        names = [str(item.get("name")) for item in doc
                 if isinstance(item, dict) and item.get("name")]
        if not names:
            return []
        return [self.finding(
            url=url,
            summary="Flowise lists " + str(len(names)) + " chatflow(s) without auth.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(request=snap.request.render(), response=_snippet(snap),
                              matched=tuple(names[:6])),
            slot="flowise-chatflows",
        )]


@register
class ComfyUiExposedCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-AI-011", name="ComfyUI instance exposed",
        severity=Severity.MEDIUM,
        summary=("`/system_stats` returned ComfyUI's device and system inventory. An "
                 "open instance accepts workflow uploads and runs them on the host's "
                 "GPU, and its history API exposes every image it generated."),
        remediation=("Run ComfyUI behind an authenticated reverse proxy (or "
                     "`--enable-cors-header` with auth), bind it to loopback and "
                     "restrict the exposed API."),
        cwe=("CWE-306",), owasp=("A01:2021",), tags=("ai", "exposure"), cost=1,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        url = ctx.url("system_stats")
        snap = await ctx.get(url)
        if snap is None or snap.error:
            return []
        doc = _obj(snap.text(200_000))
        if not doc or "system" not in doc or "devices" not in doc:
            return []
        if not isinstance(doc.get("devices"), list):
            return []
        return [self.finding(
            url=url,
            summary="ComfyUI system inventory is reachable without authentication.",
            confidence=Confidence.CONFIRMED,
            evidence=Evidence(
                request=snap.request.render(),
                response=_snippet(snap),
                matched=("system", "devices"),
            ),
            slot="comfyui-stats",
        )]
