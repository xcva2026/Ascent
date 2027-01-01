"""Is this finding the one I already fixed three months ago?

A scan that cannot answer that question makes an operator re-read the same findings
every run. The answer here is deliberately dumb and inspectable: token overlap on the
title, the check id, and the shape of the path (digits and uuids folded away), with
every contribution printed so a wrong answer can be argued with.

No model, no embeddings: a similarity you cannot explain is a similarity you cannot
trust enough to suppress anything.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Sequence

__all__ = ["Similar", "Ranker", "tokens", "path_shape", "overlap"]

#: Words that carry no signal in a finding title.
STOPWORDS = frozenset("""
    a an and are as at be by for from has have in into is it its of on or that the
    this to was were with without via not no missing absent weak detected found
    present enabled allowed exposed delivered served response request
""".split())

_DIGITS = re.compile(r"\b\d+\b")
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_TOKEN = re.compile(r"[a-z0-9]+")


def path_shape(url: str) -> str:
    """The path with concrete ids folded away: /users/42 -> /users/{id}."""
    text = (url or "").split("?")[0]
    if "://" in text:
        text = text.split("://", 1)[1]
        text = "/" + text.split("/", 1)[1] if "/" in text else "/"
    text = _UUID.sub("{id}", text)
    text = _DIGITS.sub("{id}", text)
    return text.rstrip("/") or "/"


def host_of(url: str) -> str:
    """Just the host, so "same issue, different site" can be said out loud."""
    text = (url or "").strip()
    if "://" not in text:
        return ""
    return text.split("://", 1)[1].split("/", 1)[0].lower()


def tokens(text: str) -> set[str]:
    """Lowercase word tokens, minus stopwords and bare numbers."""
    return {token for token in _TOKEN.findall((text or "").lower())
            if token not in STOPWORDS and not token.isdigit() and len(token) > 1}


def overlap(left: set[str], right: set[str]) -> float:
    """Jaccard. Zero when either side is empty - silence is not similarity."""
    if not left or not right:
        return 0.0
    return len(left & right) / float(len(left | right))


@dataclass(frozen=True)
class Similar:
    fingerprint: str
    check_id: str
    url: str
    title: str
    status: str
    score: float
    why: str

    def as_dict(self) -> dict[str, Any]:
        return {"fingerprint": self.fingerprint, "check_id": self.check_id,
                "url": self.url, "title": self.title, "status": self.status,
                "score": round(self.score, 3), "why": self.why}


@dataclass
class Ranker:
    """Ranks stored findings against a target one, with an optional token cache."""

    conn: sqlite3.Connection | None = None
    _cache: dict[str, set[str]] = field(default_factory=dict)

    def _remember(self, key: str, value: set[str]) -> None:
        self._cache[key] = value
        if self.conn is None:
            return
        try:
            self.conn.execute(
                "INSERT OR REPLACE INTO kb_cache(name, key, value, built_at)"
                " VALUES (?,?,?,datetime('now'))",
                ("tokens", key, json.dumps(sorted(value))))
            self.conn.commit()
        except sqlite3.Error:
            pass                      # a cache that fails is a cache, not an error

    def _recall(self, key: str) -> set[str] | None:
        if key in self._cache:
            return self._cache[key]
        if self.conn is None:
            return None
        try:
            row = self.conn.execute(
                "SELECT value FROM kb_cache WHERE name=? AND key=?",
                ("tokens", key)).fetchone()
        except sqlite3.Error:
            return None
        if not row:
            return None
        try:
            value = set(json.loads(str(row[0])))
        except (TypeError, ValueError):
            return None
        self._cache[key] = value
        return value

    def tokens_for(self, fingerprint: str, text: str) -> set[str]:
        cached = self._recall(fingerprint)
        if cached is not None:
            return cached
        value = tokens(text)
        self._remember(fingerprint, value)
        return value

    def rank(self, target: dict[str, Any], rows: Sequence[dict[str, Any]], *,
             limit: int = 5, floor: float = 0.15) -> list[Similar]:
        """Best matches first. Below the floor means "not similar", not "weak"."""
        target_text = " ".join([str(target.get("title") or ""),
                                str(target.get("summary") or "")])
        target_tokens = tokens(target_text)
        target_shape = path_shape(str(target.get("url") or ""))
        target_host = host_of(str(target.get("url") or ""))
        target_check = str(target.get("check_id") or "")
        target_fp = str(target.get("fingerprint") or "")
        scored: list[Similar] = []
        for row in rows:
            fingerprint = str(row.get("fingerprint") or "")
            if not fingerprint or fingerprint == target_fp:
                continue
            check_id = str(row.get("check_id") or "")
            text = " ".join([str(row.get("title") or ""), str(row.get("summary") or "")])
            score, why = 0.0, []
            shared = overlap(target_tokens, self.tokens_for(fingerprint, text))
            if shared > 0:
                score += 0.6 * shared
                why.append("title overlap %.2f" % shared)
            if check_id and check_id == target_check:
                score += 0.3
                why.append("same check")
            if path_shape(str(row.get("url") or "")) == target_shape:
                score += 0.1
                why.append("same path shape")
            row_host = host_of(str(row.get("url") or ""))
            if row_host and target_host:
                if row_host == target_host:
                    score += 0.05
                    why.append("same host")
                else:
                    why.append("different host")
            if score < floor:
                continue
            scored.append(Similar(
                fingerprint=fingerprint, check_id=check_id,
                url=str(row.get("url") or ""), title=str(row.get("title") or ""),
                status=str(row.get("status") or ""), score=score,
                why="; ".join(why) or "below floor",
            ))
        scored.sort(key=lambda item: (-item.score, item.fingerprint))
        return scored[:limit]
