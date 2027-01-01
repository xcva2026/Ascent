"""Optional Rust fast path for HTML extraction (A4).

The reference implementation is lowhunt.crawl._PageParser, built on html.parser.
This module speaks to a small Rust cdylib that reproduces the same extraction
and **bails out** (returns None) on anything it is not certain about: unknown
character references, declarations, processing instructions, invalid UTF-8.

Bailing out is the whole safety story: the fast path can only ever be slower,
never different, because every uncertain document falls back to Python.

Enable with LOWHUNT_FAST=1 (plus the dll on PATH or LOWHUNT_FAST_LIB).
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
from typing import Any

_LIB: ctypes.CDLL | None = None
_TRIED = False


def find_library(explicit: str | None = None) -> str | None:
    candidates = [explicit, os.environ.get("LOWHUNT_FAST_LIB")]
    for name in ("lowhunt_fast.dll", "lowhunt_fast.so", "lowhunt_fast.dylib"):
        candidates.append(shutil.which(name))
    candidates.append(str(os.path.join(os.path.dirname(__file__), "lowhunt_fast.dll")))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def load(explicit: str | None = None) -> ctypes.CDLL | None:
    global _LIB, _TRIED
    if _LIB is not None or _TRIED:
        return _LIB
    _TRIED = True
    path = find_library(explicit)
    if path is None:
        return None
    try:
        lib = ctypes.CDLL(path)
        lib.lh_parse_html.restype = ctypes.c_void_p
        lib.lh_parse_html.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.lh_free.restype = None
        lib.lh_free.argtypes = [ctypes.c_void_p]
        _LIB = lib
    except OSError:
        _LIB = None
    return _LIB


def enabled() -> bool:
    if os.environ.get("LOWHUNT_FAST", "").lower() not in ("1", "true", "yes", "on"):
        return False
    return load() is not None


def parse_raw(html: str) -> dict[str, Any] | None:
    """Extraction result, or None when the document is out of scope."""
    lib = load()
    if lib is None:
        return None
    data = html.encode("utf-8", "replace")
    pointer = lib.lh_parse_html(data, len(data))
    if not pointer:
        return None
    try:
        blob = ctypes.string_at(pointer)
    finally:
        lib.lh_free(pointer)
    try:
        return json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


__all__ = ["enabled", "find_library", "load", "parse_raw"]
