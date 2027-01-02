"""HAR 1.2 recording, so a scan can be replayed in Chrome DevTools (E2).

The point is not archival: a report says "this response proved the finding", and
the next question is always "what did the request actually look like". A HAR the
browser can open answers that without re-running the scan against somebody
elses server.

What is recorded: method, URL, status, both header sets, and a capped body. What
is deliberately not recorded: cookies are kept as headers only (they are part of
the request that was sent), and bodies are truncated - a HAR is a debugging aid,
not a copy of the site.
"""

from __future__ import annotations

import json
import time

VERSION = "1.2"
CREATOR = {"name": "lowhunt", "version": "1.0.0-b3-Pro"}
#: body cap for one side of one exchange
BODY_LIMIT = 64 * 1024


def entry(snapshot) -> dict:
    """One HAR entry from one Snapshot."""
    request = snapshot.request
    request_headers = [{"name": str(k), "value": str(v)}
                       for k, v in (request.headers or {}).items()]
    response_headers = [{"name": name, "value": value}
                        for name, value in snapshot.headers.items()]
    body = snapshot.text(BODY_LIMIT)
    started = time.time()
    return {
        "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(started)) + "Z",
        "time": float(snapshot.elapsed_ms or 0.0),
        "request": {
            "method": request.method,
            "url": request.url,
            "httpVersion": "HTTP/1.1",
            "headers": request_headers,
            "queryString": [],
            "headersSize": -1,
            "bodySize": len(request.body or ""),
        },
        "response": {
            "status": int(snapshot.status or 0),
            "statusText": "",
            "httpVersion": snapshot.http_version or "HTTP/1.1",
            "headers": response_headers,
            "content": {"size": len(snapshot.body or b""), "mimeType": snapshot.content_type or "",
                        "text": body},
            "redirectURL": (snapshot.header("location") or ""),
            "headersSize": -1,
            "bodySize": len(snapshot.body or b""),
        },
        "cache": {},
        "timings": {"send": 0, "wait": float(snapshot.elapsed_ms or 0.0), "receive": 0},
        "_lowhunt": {"tags": list(snapshot.tags or ()),
                     "truncated": bool(getattr(snapshot, "truncated", False))},
    }


def build(snapshots) -> dict:
    return {
        "log": {
            "version": VERSION,
            "creator": CREATOR,
            "entries": [entry(snapshot) for snapshot in snapshots],
        }
    }


def write(path, snapshots) -> str:
    payload = build(snapshots)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False)
    return path


__all__ = ["BODY_LIMIT", "CREATOR", "VERSION", "build", "entry", "write"]
