"""Which endpoints look like they name a record rather than a page.

Cross-identity checks need a resource: something addressed by an id, where the
answer for one user can leak to another. Historically the operator had to list
those by hand, which meant the check only ran on sites somebody had already
audited - the opposite of what a scanner is for.

This module derives candidates from what the crawl found. The rules are narrow on
purpose: a false candidate costs one request and a confusing report line, so only
clear id shapes qualify.
"""

from __future__ import annotations

import re
from typing import Iterable

__all__ = ["MAX_CANDIDATES", "derive", "looks_like_resource"]

#: How many candidates to offer. The check takes a handful; a long list would just
#: be a slower way to probe the same site.
MAX_CANDIDATES = 8

#: A numeric path segment: /orders/123
_NUMBER_SEGMENT = re.compile(r"/\d{1,12}(?=/|$)")
#: A uuid anywhere in the path
_UUID = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}", re.I)
#: An id-ish query parameter with a value
_ID_PARAM = re.compile(r"[?&](id|uid|user_?id|account_?id|order_?id|doc_?id)=\d+", re.I)


def looks_like_resource(path: str) -> bool:
    """True when the path addresses one record rather than a collection or a page."""
    if not path or path == "/":
        return False
    return bool(_NUMBER_SEGMENT.search(path) or _UUID.search(path)
                or _ID_PARAM.search(path))


def derive(paths: Iterable[str], limit: int = MAX_CANDIDATES) -> list[str]:
    """In-scope-looking resource paths, cheapest and most specific first."""
    out: list[str] = []
    seen: set[str] = set()
    for path in paths:
        value = str(path or "").strip()
        if not value.startswith("/") or value in seen:
            continue
        if not looks_like_resource(value):
            continue
        seen.add(value)
        out.append(value)
        if len(out) >= limit:
            break
    return out

