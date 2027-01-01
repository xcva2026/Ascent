"""The SDK can download a report artefact (roadmap D1 gap, found by gen_sdk).

gen_sdk --check reported GET /api/v1/file missing from the hand-written client.
These two tests pin the fix: the URL the method builds, and the fact that a
non-JSON body comes back as bytes instead of being forced through json.loads.
"""

from __future__ import annotations

import io
import sys
import urllib.error
import urllib.request
import pathlib

import pytest

SDK = pathlib.Path(__file__).resolve().parent.parent / "sdk" / "python"
sys.path.insert(0, str(SDK))

import lowhunt_sdk as sdk  # noqa: E402


class FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def read(self) -> bytes:
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_file_builds_the_documented_url_and_returns_bytes(monkeypatch):
    seen = {}

    def fake_urlopen(request, timeout=None):
        seen["url"] = request.full_url
        seen["token"] = request.get_header("X-lowhunt-token")
        return FakeResponse(b"%PDF-1.4 binary report")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = sdk.Client("http://127.0.0.1:8808", token="t0k")
    payload = client.file("reports/scan.html")
    assert payload == b"%PDF-1.4 binary report"
    assert seen["url"] == "http://127.0.0.1:8808/api/v1/file?path=reports%2Fscan.html"
    assert seen["token"] == "t0k"


def test_file_reports_a_server_error_with_the_status(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise urllib.error.HTTPError(request.full_url, 404, "not found", {},
                                     io.BytesIO(b"no such file"))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    client = sdk.Client("http://127.0.0.1:8808")
    with pytest.raises(sdk.LowhuntError) as caught:
        client.file("reports/missing.json")
    assert caught.value.status == 404
