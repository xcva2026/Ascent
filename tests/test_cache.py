"""The disk cache: it must never turn a read into a lie."""

from __future__ import annotations

import os
import tempfile

from lowhunt.cache import DiskCache
from lowhunt.transport import Headers, RequestRecord, Snapshot


def _snapshot(url: str = "http://h/a", status: int = 200, body: bytes = b"hello") -> Snapshot:
    return Snapshot(
        request=RequestRecord(method="GET", url=url),
        status=status,
        headers=Headers([("content-type", "text/plain")]),
        body=body,
    )


def _cache(ttl: float = 60.0) -> DiskCache:
    return DiskCache(os.path.join(tempfile.mkdtemp(), "c.db"), ttl=ttl)


def test_a_stored_read_comes_back_byte_identical() -> None:
    cache = _cache()
    assert cache.put("GET", "http://h/a", None, _snapshot()) is True
    hit = cache.get("GET", "http://h/a")
    assert hit is not None
    assert hit.body == b"hello"
    assert hit.status == 200
    assert hit.headers.to_dict()["content-type"] == "text/plain"
    assert hit.tags == ("disk-cache",)


def test_a_write_is_never_served_from_disk() -> None:
    cache = _cache()
    snapshot = _snapshot()
    assert cache.put("POST", "http://h/a", None, snapshot) is False
    assert cache.get("POST", "http://h/a") is None


def test_an_expired_entry_is_not_returned() -> None:
    cache = DiskCache(os.path.join(tempfile.mkdtemp(), "c.db"), ttl=0.001)
    cache.put("GET", "http://h/a", None, _snapshot())
    import time

    time.sleep(0.05)
    assert cache.get("GET", "http://h/a") is None


def test_a_server_error_is_not_cached() -> None:
    cache = _cache()
    assert cache.put("GET", "http://h/a", None, _snapshot(status=503)) is False


def test_a_corrupted_body_is_dropped_not_served() -> None:
    cache = _cache()
    cache.put("GET", "http://h/a", None, _snapshot())
    row = cache._db.execute("SELECT body_path FROM response_cache").fetchone()
    with open(str(row[0]), "wb") as handle:
        handle.write(b"tampered")
    assert cache.get("GET", "http://h/a") is None
    assert cache.stats()["entries"] == 0           # dropped, not left to rot


def test_the_body_key_is_part_of_the_identity() -> None:
    cache = _cache()
    cache.put("GET", "http://h/a", "x=1", _snapshot(body=b"one"))
    assert cache.get("GET", "http://h/a", "x=2") is None
    assert cache.get("GET", "http://h/a", "x=1").body == b"one"


def test_an_empty_body_is_not_worth_storing() -> None:
    cache = _cache()
    assert cache.put("GET", "http://h/a", None, _snapshot(body=b"")) is False
