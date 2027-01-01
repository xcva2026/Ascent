"""--har writes a replayable HAR 1.2 file (roadmap E2).

A report proves a finding; the HAR answers the next question - what exactly did
the request look like - without running the scan again.
"""

from __future__ import annotations

import json

import httpx

from conftest import run

from lowhunt import har
from lowhunt.config import ScanConfig
from lowhunt.transport import Transport


def transport(handler, **kw) -> Transport:
    config = ScanConfig(targets=["https://example.com"], rate=0, concurrency=2, **kw)
    made = Transport(config, "example.com")
    made._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return made


def test_nothing_is_recorded_unless_asked():
    made = transport(lambda request: httpx.Response(200, content=b"hi"))

    async def go():
        await made.get("https://example.com/a", cache=False)
        await made.aclose()

    run(go())
    assert made.har_exchanges() == []


def test_every_exchange_is_kept_when_a_path_is_given(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"X-Probe": "1"}, content=b"hello")

    made = transport(handler, har_path=str(tmp_path / "scan.har"))

    async def go():
        await made.get("https://example.com/a", cache=False)
        await made.get("https://example.com/b", cache=False)
        await made.aclose()

    run(go())
    assert len(made.har_exchanges()) == 2
    path = har.write(str(tmp_path / "scan.har"), made.har_exchanges())
    payload = json.loads(open(path, encoding="utf-8").read())
    entries = payload["log"]["entries"]
    assert payload["log"]["version"] == "1.2"
    assert [e["request"]["url"] for e in entries] == [
        "https://example.com/a", "https://example.com/b"]
    assert entries[0]["response"]["status"] == 200
    assert {"name": "x-probe", "value": "1"} in [
        {"name": k.lower(), "value": v} for k, v in
        [(h["name"], h["value"]) for h in entries[0]["response"]["headers"]]]
    assert entries[0]["response"]["content"]["text"] == "hello"


def test_a_body_is_capped_not_copied():
    big = b"x" * (har.BODY_LIMIT * 2)
    made = transport(lambda request: httpx.Response(200, content=big),
                     har_path="scan.har")

    async def go():
        await made.get("https://example.com/big", cache=False)
        await made.aclose()

    run(go())
    entries = har.build(made.har_exchanges())["log"]["entries"]
    assert len(entries[0]["response"]["content"]["text"]) == har.BODY_LIMIT
