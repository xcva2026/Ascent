"""Two sets of credentials, so "can B read A's record" is answerable (A2).

An IDOR is not a property of a URL; it is a property of a URL *and* two
identities. The scanner therefore needs both, and it needs them to be different:
probing with one identity twice proves nothing.

Configuration shape (inside the usual auth block):

    auth:
      identities:
        - name: alice
          cookie: "session=aaa"
        - name: bob
          cookie: "session=bbb"
      idor_paths: ["/orders/1", "/invoices/7"]

Resources are listed, never guessed. A scanner cannot tell which URL belongs to
who; the operator can, and saying so keeps the finding defensible.
"""

from __future__ import annotations

from dataclasses import dataclass

from lowhunt.utils import LOG


@dataclass(frozen=True)
class Identity:
    name: str
    cookie: str = ""
    headers: tuple[tuple[str, str], ...] = ()

    @property
    def usable(self) -> bool:
        return bool(self.cookie or self.headers)

    def as_headers(self) -> dict[str, str]:
        out = dict(self.headers)
        if self.cookie:
            out["Cookie"] = self.cookie
        return out


def _identity(raw: object, index: int) -> Identity | None:
    if not isinstance(raw, dict):
        return None
    name = str(raw.get("name") or f"identity-{index}").strip()
    cookie = str(raw.get("cookie") or "").strip()
    headers_raw = raw.get("headers") or {}
    headers: list[tuple[str, str]] = []
    if isinstance(headers_raw, dict):
        headers = [(str(k).strip(), str(v).strip()) for k, v in headers_raw.items()]
    elif isinstance(headers_raw, (list, tuple)):
        for item in headers_raw:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                headers.append((str(item[0]).strip(), str(item[1]).strip()))
    identity = Identity(name=name, cookie=cookie, headers=tuple(headers))
    return identity if identity.usable else None


def from_config(config) -> list[Identity]:
    """Identities from the auth block; unusable entries are dropped with a log."""
    block = getattr(config, "auth", None) or {}
    raw = block.get("identities") if isinstance(block, dict) else None
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[Identity] = []
    for index, item in enumerate(raw, 1):
        identity = _identity(item, index)
        if identity is None:
            LOG.warning("auth.identities[%d] has no cookie and no headers; ignored", index)
            continue
        out.append(identity)
    # Two identical identities are one identity wearing two names.
    if len(out) >= 2 and out[0].as_headers() == out[1].as_headers():
        LOG.warning("auth.identities[0] and [1] are identical; IDOR probing skipped")
        return []
    return out


def resources(config, target, extra: Iterable[str] = ()) -> list[str]:
    """Which URLs to compare across identities.

    An explicit list always wins. When there is none, the caller may pass candidates
    the crawl derived - the check still decides, but it no longer needs a human to
    write the site's resource map before it can run at all.
    """
    block = getattr(config, "auth", None) or {}
    if not isinstance(block, dict):
        return []
    raw = block.get("idor_paths") or block.get("protected_paths") or []
    if isinstance(raw, str):
        raw = [item.strip() for item in raw.split(",") if item.strip()]
    out: list[str] = []
    for item in raw:
        value = str(item).strip()
        if not value:
            continue
        if value.startswith(("http://", "https://")):
            out.append(value)
        elif value.startswith("/"):
            out.append(target.origin + value)
        else:
            out.append(target.origin + "/" + value)
    if not out:
        for candidate in extra:
            path = str(candidate or "").strip()
            if not path.startswith("/"):
                continue
            out.append(target.origin + path)
    return list(dict.fromkeys(out))


__all__ = ["Identity", "from_config", "resources"]