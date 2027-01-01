"""Directory/file discovery from a wordlist.

The dictionary is shipped as knowledge-base data and is opt-in: nothing is probed
unless the operator asks for it with --brute N. That is a risk decision, and it
belongs to whoever owns the target, not to a default.

Every probe goes through the transport, so the global rate limiter and the request
budget apply exactly as they do everywhere else. A 429, or two 503s in a row, ends
the run: continuing to hammer a server that already said stop is how a
reconnaissance tool becomes an incident.
"""

from __future__ import annotations

import pathlib
from typing import Iterable, Sequence

#: suffixes that never mean anything on their own
NOISE_SUFFIX = ("~", ".tmp.tmp", ".bak.bak")

#: statuses worth reporting even when the body matches the catch-all page
ANSWERED = (200, 204, 301, 302, 401, 403)


def load_words(path: str, limit: int = 200) -> list[str]:
    """Read a wordlist: one path per line, comments and blanks dropped."""
    file = pathlib.Path(path)
    if not file.exists():
        raise FileNotFoundError(path)
    words: list[str] = []
    for line in file.read_text(encoding="utf-8", errors="replace").splitlines():
        word = line.strip()
        if not word or word.startswith("#"):
            continue
        word = word.lstrip("/")
        if not word or word.endswith(NOISE_SUFFIX):
            continue
        words.append(word)
        if len(words) >= limit:
            break
    return list(dict.fromkeys(words))


def candidate_url(target, word: str) -> str:
    base = target.root.rstrip("/")
    return base + "/" + word.lstrip("/")


def looks_real(snapshot, baseline: str) -> bool:
    """A hit needs more than 200: a body unlike the catch-all page."""
    if snapshot is None or snapshot.error:
        return False
    if snapshot.status not in ANSWERED:
        return False
    if snapshot.status in (301, 302, 401, 403):
        return True                    # the path answers on its own
    body = snapshot.text(4000)
    if not body:
        return getattr(snapshot, "size", 0) > 0
    return body.strip() != baseline.strip()


def summarise(hits: list[tuple[str, int]]) -> str:
    return ", ".join(f"{path} ({status})" for path, status in hits[:10])


def wordlist_path(name: str = "dirs-common") -> str:
    """Absolute path of a shipped wordlist, or an empty string when absent."""
    try:
        from lowhunt import kb
    except Exception:  # pragma: no cover - the KB is optional
        return ""
    path = kb.DATA / "dicts" / (name + ".txt")
    return str(path) if path.exists() else ""


def words_for(limit: int, *, name: str = "dirs-common",
              extra: Iterable[str] = ()) -> list[str]:
    """Up to limit words: the shipped dictionary first, then any extras."""
    if limit <= 0:
        return []
    words: list[str] = []
    # Operator-supplied words come first: someone who names a path wants that path
    # probed, and a dictionary that fills the cap before them silently ignores it.
    for word in extra:
        word = str(word).strip().lstrip("/")
        if word:
            words.append(word)
    words = list(dict.fromkeys(words))
    path = wordlist_path(name)
    if path and len(words) < limit:
        try:
            words.extend(load_words(path, limit=limit - len(words)))
        except OSError:  # pragma: no cover - an unreadable file is not fatal
            pass
    return list(dict.fromkeys(words))[:limit]


async def probe(transport, target, words: Sequence[str], *,
                baseline: str = "", max_hits: int = 20) -> list[tuple[str, int]]:
    """GET each candidate and keep the ones that answer. Returns (url, status)."""
    hits: list[tuple[str, int]] = []
    blocked = 0
    for word in words:
        if len(hits) >= max_hits:
            break
        if transport.budget_left <= 1:
            break
        url = candidate_url(target, word)
        snapshot = await transport.get(url, cache=False, follow=False)
        if snapshot is None:
            continue
        if snapshot.status == 429:
            break
        blocked = blocked + 1 if snapshot.status == 503 else 0
        if blocked >= 2:
            break
        if looks_real(snapshot, baseline):
            hits.append((url, snapshot.status))
    return hits

