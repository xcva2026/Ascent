"""Small, dependency-free helpers: URL hygiene, text massaging, logging."""

from __future__ import annotations

import asyncio
import hashlib
import html
import ipaddress
import logging
import os
import random
import re
import string
import sys
from typing import Iterable, Iterator
from urllib.parse import (
    parse_qsl,
    quote,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

LOG = logging.getLogger("lowhunt")


def quiet_connection_resets(loop: "asyncio.AbstractEventLoop | None" = None) -> None:
    """Drop the Proactor loop's tracebacks for sockets reset at close time.

    On Windows, asyncio's ``_ProactorBasePipeTransport._call_connection_lost``
    raises ``ConnectionResetError`` when a peer resets a keep-alive socket - which
    is normal scanner traffic against servers that close idle connections. The
    loop prints a full traceback per socket, drowning the scan log. This filters
    exactly those connection-teardown exceptions and forwards everything else to
    the previous handler.
    """
    if loop is None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
    previous = loop.get_exception_handler()

    def handler(active_loop, context):
        exc = context.get("exception")
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return
        if previous is not None:
            previous(active_loop, context)
        else:
            active_loop.default_exception_handler(context)

    loop.set_exception_handler(handler)

# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #

_LEVELS = {"debug": logging.DEBUG, "info": logging.INFO, "warn": logging.WARNING,
           "warning": logging.WARNING, "error": logging.ERROR, "quiet": logging.CRITICAL}


def setup_logging(level: str = "info") -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%H:%M:%S"))
    root = logging.getLogger("lowhunt")
    root.handlers[:] = [handler]
    root.setLevel(_LEVELS.get(level.lower(), logging.INFO))
    root.propagate = False


# --------------------------------------------------------------------------- #
# URL helpers
# --------------------------------------------------------------------------- #

_TRACKING_PARAMS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "gclid", "fbclid", "msclkid", "mc_cid", "mc_eid", "ref", "referrer",
    "yclid", "_hsenc", "_hsmi", "igshid", "spm", "scm",
}

_STATIC_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp4", ".webm", ".mp3", ".wav",
    ".ogg", ".pdf", ".zip", ".gz", ".rar", ".7z", ".css", ".map",
}

MAX_URL_LEN = 2048


def absolutize(base: str, ref: str) -> str | None:
    """Resolve ``ref`` against ``base``; return None for non-navigational refs."""
    if not ref:
        return None
    ref = ref.strip()
    if ref.startswith(("javascript:", "mailto:", "tel:", "data:", "blob:", "about:", "#")):
        return None
    if ref.lower().startswith(("http://", "https://", "//")):
        cand = ref if "://" in ref else f"{urlsplit(base).scheme}:{ref}"
    else:
        cand = urljoin(base, ref)
    try:
        parts = urlsplit(cand)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return strip_fragment(cand)


def strip_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def strip_tracking(url: str) -> str:
    parts = urlsplit(url)
    if not parts.query:
        return url
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
            if k.lower() not in _TRACKING_PARAMS]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), ""))


def canonical_key(url: str) -> str:
    """Dedupe key for the crawl frontier: scheme-insensitive host, sorted query."""
    parts = urlsplit(strip_fragment(url))
    host = (parts.hostname or "").lower()
    port = parts.port
    scheme = parts.scheme.lower()
    default = (scheme == "http" and port in (None, 80)) or (scheme == "https" and port in (None, 443))
    netloc = host if default or port is None else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    query = "&".join(sorted(f"{k}={v}" for k, v in parse_qsl(parts.query, keep_blank_values=True)))
    return f"{netloc}{path}" + (f"?{query}" if query else "")


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def site_key(host: str) -> str:
    """Registrable-ish key: last two labels, three for common 2-level suffixes."""
    labels = [l for l in host.split(".") if l]
    if len(labels) <= 2:
        return ".".join(labels)
    two_level = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "mil", "sch"}
    if labels[-2] in two_level and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_static(url: str) -> bool:
    path = urlsplit(url).path.lower()
    _, _, ext = path.rpartition(".")
    return f".{ext}" in _STATIC_EXT if ext else False


def is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host in ("localhost", "localhost.localdomain") or host.endswith(".local")
    return ip.is_private or ip.is_loopback or ip.is_link_local


def with_params(url: str, updates: dict[str, str]) -> str:
    parts = urlsplit(url)
    current = dict(parse_qsl(parts.query, keep_blank_values=True))
    current.update(updates)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(current), parts.fragment))


def with_raw_params(url: str, updates: dict[str, str]) -> str:
    """Like with_params, but the new values are inserted verbatim.

    Template payloads have to reach the server with their delimiters intact.
    Percent-encoding {{7*7}} into %7B%7B7%2A7%7D%7D hides the payload from any
    WAF that matches the readable form, and makes the recorded evidence
    unreadable to the person reviewing it. Only keys and untouched values are
    encoded.
    """
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    out: list[str] = []
    replaced: set[str] = set()
    for key, value in pairs:
        if key in updates and key not in replaced:
            out.append(quote(key, safe="") + "=" + updates[key])
            replaced.add(key)
        else:
            out.append(quote(key, safe="") + "=" + quote(value, safe=""))
    for key, value in updates.items():
        if key not in replaced:
            out.append(quote(key, safe="") + "=" + value)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "&".join(out), parts.fragment))


def drop_param(url: str, name: str) -> str:
    parts = urlsplit(url)
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), parts.fragment))


def param_names(url: str) -> list[str]:
    return [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]


def truncate_middle(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    head = max(1, limit // 2 - 20)
    tail = max(1, limit - head - 20)
    return f"{text[:head]}…[{len(text) - head - tail} chars]…{text[-tail:]}"


def one_line(text: str, limit: int = 300) -> str:
    flat = " ".join(text.split())
    return truncate_middle(flat, limit)


# --------------------------------------------------------------------------- #
# Markers & hashing
# --------------------------------------------------------------------------- #

_ALPHABET = string.ascii_lowercase + string.digits


def rand_token(prefix: str = "lhw", n: int = 10) -> str:
    body = "".join(random.choice(_ALPHABET) for _ in range(n))
    return f"{prefix}{body}"


def sha1(text: "str | bytes") -> str:
    data = text.encode("utf-8", "replace") if isinstance(text, str) else text
    return hashlib.sha1(data).hexdigest()


def shannon_entropy(text: str) -> float:
    """Used by the JS secret-literal heuristic."""
    if not text:
        return 0.0
    from collections import Counter
    import math

    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def looks_like_secret(value: str) -> bool:
    """Conservative high-entropy literal detector; tuned to stay quiet."""
    if len(value) < 20 or len(value) > 200:
        return False
    if re.fullmatch(r"[a-z0-9_\-./:]+", value) and value.count("-") + value.count("_") <= 2:
        # plain words / paths / uuid-ish are not secrets
        if not re.fullmatch(r"[A-Za-z0-9+/=_-]{20,}", value):
            return False
    has_mix = bool(re.search(r"[a-z]", value)) and bool(re.search(r"[A-Z0-9]", value))
    return has_mix and shannon_entropy(value) >= 4.2


# --------------------------------------------------------------------------- #
# Text / HTML helpers
# --------------------------------------------------------------------------- #

_TAG_RE = re.compile(r"<[^>]{0,2000}>")
_WS_RE = re.compile(r"[ \t\r\f\v]+")


def strip_tags(text: str) -> str:
    return _WS_RE.sub(" ", _TAG_RE.sub(" ", text)).strip()


def unescape_all(text: str) -> str:
    prev = None
    out = text
    for _ in range(3):
        if prev == out:
            break
        prev = out
        out = html.unescape(out)
    return out


def excerpt_around(text: str, needle: str, radius: int = 120) -> str:
    idx = text.find(needle)
    if idx < 0:
        return ""
    start = max(0, idx - radius)
    end = min(len(text), idx + len(needle) + radius)
    prefix = "…" if start else ""
    suffix = "…" if end < len(text) else ""
    return prefix + one_line(text[start:end], 4 * radius) + suffix


def contains_any(haystack: str, needles: Iterable[str]) -> list[str]:
    low = haystack.lower()
    return [n for n in needles if n.lower() in low]


def dedupe_keep_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        if it in seen:
            continue
        seen.add(it)
        out.append(it)
    return out


def chunks(seq: list, size: int) -> Iterator[list]:
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def ensure_dir(path: str) -> str:
    os.makedirs(path, exist_ok=True)
    return path


def slugify(text: str, limit: int = 60) -> str:
    out = re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-")
    return (out or "scan")[:limit]


__all__ = [
    "LOG",
    "absolutize",
    "canonical_key",
    "chunks",
    "contains_any",
    "dedupe_keep_order",
    "drop_param",
    "ensure_dir",
    "excerpt_around",
    "host_of",
    "is_private_host",
    "is_static",
    "looks_like_secret",
    "one_line",
    "param_names",
    "quiet_connection_resets",
    "rand_token",
    "setup_logging",
    "sha1",
    "site_key",
    "slugify",
    "strip_fragment",
    "strip_tags",
    "strip_tracking",
    "truncate_middle",
    "unescape_all",
    "with_params",
]
