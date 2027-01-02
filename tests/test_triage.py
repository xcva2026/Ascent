"""Ollama triage: prompt building and the happy/failure paths, no model needed."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lowhunt import triage


class _Handler(BaseHTTPRequestHandler):
    captured: list[dict] = []

    def log_message(self, *args):  # quiet
        pass

    def do_GET(self):  # noqa: N802
        body = json.dumps({"models": [{"name": "llama3.1:8b"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length) or b"{}")
        _Handler.captured.append(payload)
        answer = (
            "1) fix now: LH-SQL-001\n"
            "2) false positive: none\n"
            "3) reproduce: LH-LFI-001"
        )
        body = json.dumps({"response": answer}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


REPORT = {"findings": [
    {"severity": "high", "check": "LH-SQL-001", "title": "SQL injection", "url": "https://a/1"},
    {"severity": "low", "check": "LH-HDR-003", "title": "Missing CSP", "url": "https://a/"},
]}


def test_prompt_lists_findings_worst_first():
    prompt = triage.build_prompt(REPORT, limit=5)
    assert "LH-SQL-001" in prompt and "LH-HDR-003" in prompt
    assert prompt.index("LH-SQL-001") < prompt.index("LH-HDR-003")
    assert "Do not invent findings" in prompt


def test_models_lists_local_models():
    server = _serve()
    try:
        base = "http://127.0.0.1:" + str(server.server_address[1])
        assert triage.models(base) == ["llama3.1:8b"]
    finally:
        server.shutdown()
        server.server_close()


def test_triage_returns_model_text_and_sends_the_prompt():
    _Handler.captured.clear()
    server = _serve()
    try:
        base = "http://127.0.0.1:" + str(server.server_address[1])
        text = triage.triage(REPORT, "llama3.1:8b", base=base)
        assert "LH-SQL-001" in text
        assert _Handler.captured[0]["model"] == "llama3.1:8b"
        assert "LH-SQL-001" in _Handler.captured[0]["prompt"]
    finally:
        server.shutdown()
        server.server_close()


def test_unreachable_ollama_raises_instead_of_pretending():
    with pytest.raises(triage.TriageUnavailable):
        triage.models("http://127.0.0.1:9", timeout=0.4)


def test_generate_requests_cap_the_answer_length():
    """A small model without num_predict can loop until the context fills, which
    used to hang the console's AI summary and block every later Ollama call."""
    _Handler.captured.clear()
    server = _serve()
    try:
        base = "http://127.0.0.1:" + str(server.server_address[1])
        triage.triage(REPORT, "llama3.1:8b", base=base)
        options = _Handler.captured[0].get("options") or {}
        assert 0 < options.get("num_predict", 0) <= 2048
        assert "temperature" in options
    finally:
        server.shutdown()
        server.server_close()


def test_caller_supplied_options_are_not_overwritten():
    payload = triage.bounded_payload("/api/generate", {"options": {"num_predict": 5}})
    assert payload["options"] == {"num_predict": 5}
    assert "options" not in triage.bounded_payload("/api/tags", {"model": "x"})
