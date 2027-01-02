"""Tests for the eleven AI/LLM infrastructure exposure checks.

Every check is a pure request -> response-shape decision, so a fake context that
returns canned snapshots exercises both the positive and the negative branch
without opening a socket.
"""

from __future__ import annotations

import pytest

from lowhunt.checks import ai_exposure
from lowhunt.headers import Headers
from lowhunt.snapshot import RequestRecord, Snapshot


def snap(url: str, body: str, status: int = 200) -> Snapshot:
    return Snapshot(
        request=RequestRecord("GET", url),
        status=status,
        headers=Headers((("Content-Type", "application/json"),)),
        body=body.encode("utf-8"),
    )


class FakeCtx:
    def __init__(self, responses: dict[str, Snapshot]):
        self.responses = responses
        self.requests: list[str] = []

    def url(self, path: str) -> str:
        return "http://h/" + path.lstrip("/")

    async def get(self, url: str, **kwargs):
        self.requests.append(url)
        return self.responses.get(url)

    async def post(self, url: str, **kwargs):
        self.requests.append(url)
        return self.responses.get(url)


def ctx(**paths: tuple[str, int]) -> FakeCtx:
    return FakeCtx({
        "http://h/" + path.lstrip("/"): snap("http://h/" + path.lstrip("/"), body, status)
        for path, (body, status) in paths.items()
    })


@pytest.mark.asyncio
async def test_ollama_needs_a_model_list():
    ok = await ai_exposure.OllamaExposedCheck().run(
        ctx(**{"api/tags": ('{"models":[{"name":"llama3:latest"}]}', 200)}), object())
    assert len(ok) == 1 and ok[0].check_id == "LH-AI-001"
    bad = await ai_exposure.OllamaExposedCheck().run(
        ctx(**{"api/tags": ('{"error":"not found"}', 404)}), object())
    assert bad == []


@pytest.mark.asyncio
async def test_open_webui_needs_marker_and_version():
    hit = await ai_exposure.OpenWebuiExposedCheck().run(
        ctx(**{"auth": ("<title>Open WebUI</title>", 200),
               "api/version": ('{"version":"0.5.7"}', 200)}), object())
    assert len(hit) == 1 and hit[0].check_id == "LH-AI-002"
    miss = await ai_exposure.OpenWebuiExposedCheck().run(
        ctx(**{"auth": ("<title>Login</title>", 200),
               "api/version": ('{"version":"0.5.7"}', 200)}), object())
    assert miss == []


@pytest.mark.asyncio
async def test_gradio_needs_components_and_dependencies():
    hit = await ai_exposure.GradioExposedCheck().run(
        ctx(**{"config": ('{"components":[],"dependencies":[]}', 200)}), object())
    assert len(hit) == 1 and hit[0].check_id == "LH-AI-003"
    miss = await ai_exposure.GradioExposedCheck().run(
        ctx(**{"config": ('{"components":[]}', 200)}), object())
    assert miss == []


@pytest.mark.asyncio
async def test_streamlit_needs_ok_and_allowed_origins():
    hit = await ai_exposure.StreamlitExposedCheck().run(
        ctx(**{"_stcore/health": ("ok", 200),
               "_stcore/host-config": ('{"allowedOrigins":["x"]}', 200)}), object())
    assert len(hit) == 1 and hit[0].check_id == "LH-AI-004"
    miss = await ai_exposure.StreamlitExposedCheck().run(
        ctx(**{"_stcore/health": ("down", 200),
               "_stcore/host-config": ('{"allowedOrigins":["x"]}', 200)}), object())
    assert miss == []


@pytest.mark.asyncio
async def test_openai_compatible_needs_object_list_and_data():
    hit = await ai_exposure.OpenAiCompatibleExposedCheck().run(
        ctx(**{"v1/models": ('{"object":"list","data":[{"id":"llama"}]}', 200)}), object())
    assert len(hit) == 1 and hit[0].check_id == "LH-AI-005"
    miss = await ai_exposure.OpenAiCompatibleExposedCheck().run(
        ctx(**{"v1/models": ('{"object":"list","data":[]}', 200)}), object())
    assert miss == []


@pytest.mark.asyncio
async def test_litellm_liveliness_signature():
    hit = await ai_exposure.LiteLlmExposedCheck().run(
        ctx(**{"health/liveliness": ("I'm alive!", 200)}), object())
    assert len(hit) == 1 and hit[0].check_id == "LH-AI-006"
    miss = await ai_exposure.LiteLlmExposedCheck().run(
        ctx(**{"health/liveliness": ("ok", 200)}), object())
    assert miss == []


@pytest.mark.asyncio
async def test_mcp_needs_jsonrpc_result_with_protocol():
    hit = await ai_exposure.McpHttpExposedCheck().run(
        ctx(**{"mcp": ('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}', 200)}),
        object())
    assert len(hit) == 1 and hit[0].check_id == "LH-AI-007"
    miss = await ai_exposure.McpHttpExposedCheck().run(
        ctx(**{"mcp": ('{"error":"unauthorized"}', 401)}), object())
    assert miss == []


@pytest.mark.asyncio
async def test_vector_databases_need_their_own_shape():
    qdrant = await ai_exposure.QdrantExposedCheck().run(
        ctx(**{"collections": ('{"result":{"collections":[{"name":"docs"}]},"status":"ok"}', 200)}),
        object())
    assert len(qdrant) == 1 and qdrant[0].check_id == "LH-AI-008"

    weaviate = await ai_exposure.WeaviateExposedCheck().run(
        ctx(**{"v1/meta": ('{"hostname":"h","version":"1.25","modules":{}}', 200)}), object())
    assert len(weaviate) == 1 and weaviate[0].check_id == "LH-AI-009"

    chroma = await ai_exposure.ChromaExposedCheck().run(
        ctx(**{"api/v1/heartbeat": ('{"nanosecond heartbeat":123}', 200)}), object())
    assert len(chroma) == 1 and chroma[0].check_id == "LH-AI-010"

    comfy = await ai_exposure.ComfyUiExposedCheck().run(
        ctx(**{"system_stats": ('{"system":{},"devices":[]}', 200)}), object())
    assert len(comfy) == 1 and comfy[0].check_id == "LH-AI-011"


@pytest.mark.asyncio
async def test_vector_database_negative_shapes():
    assert await ai_exposure.QdrantExposedCheck().run(
        ctx(**{"collections": ('{"status":"error"}', 200)}), object()) == []
    assert await ai_exposure.WeaviateExposedCheck().run(
        ctx(**{"v1/meta": ('{"version":"1"}', 200)}), object()) == []
    assert await ai_exposure.ChromaExposedCheck().run(
        ctx(**{"api/v1/heartbeat": ('{"ok":true}', 200)}), object()) == []
    assert await ai_exposure.ComfyUiExposedCheck().run(
        ctx(**{"system_stats": ('{"system":{}}', 200)}), object()) == []


@pytest.mark.asyncio
async def test_llama_cpp_textgen_and_flowise():
    llama = await ai_exposure.LlamaCppExposedCheck().run(
        ctx(**{"props": ('{"default_generation_settings":{"n_ctx":4096},"total_slots":1}', 200)}),
        object())
    assert len(llama) == 1 and llama[0].check_id == "LH-AI-012"

    textgen = await ai_exposure.TextGenerationWebuiExposedCheck().run(
        ctx(**{"api/v1/model": ('{"result":"Llama-3.1-8B"}', 200)}), object())
    assert len(textgen) == 1 and textgen[0].check_id == "LH-AI-013"
    assert await ai_exposure.TextGenerationWebuiExposedCheck().run(
        ctx(**{"api/v1/model": ('{"result":""}', 200)}), object()) == []

    flowise = await ai_exposure.FlowiseExposedCheck().run(
        ctx(**{"api/v1/chatflows": ('[{"id":"f1","name":"support-bot"}]', 200)}), object())
    assert len(flowise) == 1 and flowise[0].check_id == "LH-AI-014"
    assert await ai_exposure.FlowiseExposedCheck().run(
        ctx(**{"api/v1/chatflows": ("[]", 200)}), object()) == []
