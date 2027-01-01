"""The immutable record of one HTTP exchange.

``Snapshot`` is the boundary object between "the network" and "everything else".
Checks read snapshots, reports are generated from snapshots, and nothing may
re-fetch to build a finding. Making it a plain dataclass with no client
reference is what allows a finding to outlive the connection that produced it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlsplit

from lowhunt.headers import EMPTY_HEADERS, Headers
from lowhunt.utils import one_line, truncate_middle

_REASONS = {
    200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently",
    302: "Found", 303: "See Other", 304: "Not Modified", 307: "Temporary Redirect",
    308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized",
    403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
    406: "Not Acceptable", 418: "I'm a teapot", 429: "Too Many Requests",
    500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
    503: "Service Unavailable", 504: "Gateway Timeout",
}


def reason_phrase(status: int) -> str:
    return _REASONS.get(status, "")


# --------------------------------------------------------------------------- #
# Request
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class RequestRecord:
    method: str
    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: str | None = None

    def render(self, *, hide_auth: bool = True) -> str:
        parts = urlsplit(self.url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        lines = [f"{self.method} {target} HTTP/1.1", f"Host: {parts.netloc or ''}"]
        for key, value in self.headers.items():
            if hide_auth and key.lower() in ("authorization", "cookie", "proxy-authorization"):
                value = _redact_header(value)
            lines.append(f"{key}: {one_line(value, 200)}")
        if self.body:
            lines.append("")
            lines.append(truncate_middle(self.body, 800))
        return "\n".join(lines)

    @property
    def size_hint(self) -> int:
        return (
            len(self.url)
            + sum(len(k) + len(v) for k, v in self.headers.items())
            + len(self.body or "")
        )


def _redact_header(value: str) -> str:
    token = value.split()[-1] if " " in value else value
    if len(token) <= 8:
        return value
    return value.replace(token, token[:4] + "…" + token[-2:])


# --------------------------------------------------------------------------- #
# Response
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Snapshot:
    """One HTTP exchange. Body is decoded bytes, already bounded."""

    request: RequestRecord
    status: int
    headers: Headers = field(default_factory=lambda: EMPTY_HEADERS)
    body: bytes = b""
    elapsed_ms: float = 0.0
    http_version: str = "HTTP/1.1"
    history: tuple[str, ...] = ()
    truncated: bool = False
    error: str | None = None
    tags: tuple[str, ...] = ()

    # -- content helpers --------------------------------------------------- #

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").split(";")[0].strip().lower()

    @property
    def charset(self) -> str:
        raw = self.headers.get("content-type") or ""
        for piece in raw.split(";")[1:]:
            piece = piece.strip()
            if piece.lower().startswith("charset="):
                return piece.split("=", 1)[1].strip("\"' ") or "utf-8"
        return "utf-8"

    @property
    def is_html(self) -> bool:
        return self.content_type in ("text/html", "application/xhtml+xml")

    @property
    def is_text(self) -> bool:
        # A missing Content-Type is not evidence of binary. Servers omit it all
        # the time (proxies strip it, hand-rolled handlers never send it), and
        # treating that as "not text" silently disabled every body-based check
        # against exactly the sloppy servers most likely to be vulnerable.
        if not self.content_type:
            return True
        return self.content_type.startswith("text/") or self.content_type in (
            "application/json", "application/xml", "application/javascript",
            "application/x-javascript", "text/javascript",
        )

    @property
    def location(self) -> str | None:
        return self.headers.get("location") or None

    @property
    def size(self) -> int:
        """Rough retained bytes, used by the cache budget."""
        return len(self.body) + self.request.size_hint + 256

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name, default)

    def headers_multi(self, name: str) -> list[str]:
        return self.headers.get_all(name)

    # -- decoding ---------------------------------------------------------- #

    def text(self, limit: int | None = None) -> str:
        body = self.body if limit is None else self.body[:limit]
        for encoding in (self.charset, "utf-8", "latin-1"):
            try:
                return body.decode(encoding, errors="replace")
            except LookupError:
                continue
        return body.decode("utf-8", errors="replace")

    def json(self) -> object:
        """Parsed JSON, or None. Narrow it before use: the shape is the server's."""
        try:
            return json.loads(self.text())
        except Exception:  # noqa: S110 - a non-JSON body is an expected outcome
            return None

    # -- evidence ---------------------------------------------------------- #

    def render_response(self, max_body: int = 900) -> str:
        head = [f"{self.http_version} {self.status} {reason_phrase(self.status)}"]
        for key, value in self.headers.items():
            head.append(f"{key}: {one_line(value, 200)}")
        out = "\n".join(head)
        if self.body:
            body = self.text(max_body)
            if self.truncated or len(self.body) > max_body:
                body = truncate_middle(body, max_body)
            out += "\n\n" + body
        return out

    def render_exchange(self, max_body: int = 700) -> str:
        return self.request.render() + "\n\n" + self.render_response(max_body)


__all__ = ["RequestRecord", "Snapshot", "reason_phrase"]
