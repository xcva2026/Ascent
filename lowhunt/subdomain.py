"""Sub-domain discovery, read-only (F2).

Certificate transparency is the polite source: it is public data, it needs one
HTTPS request, and it does not touch the target at all. DNS resolution then says
which names actually point somewhere. Nothing here sends traffic to the names it
finds - that is the scan job, and the operator decides whether to start it.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

CRTSH = "https://crt.sh/?q=%25.{host}&output=json"


def _default_fetch(url: str, timeout: float) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "lowhunt/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return response.read()


def parse_crtsh(payload: bytes, host: str) -> list[str]:
    """Unique names for host from a crt.sh JSON answer, wildcards stripped."""
    try:
        rows = json.loads(payload.decode("utf-8", "replace"))
    except ValueError:
        return []
    if not isinstance(rows, list):
        return []
    out: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        for name in str(row.get("name_value") or "").splitlines():
            candidate = name.strip().lower().lstrip("*-.")
            if candidate.endswith("." + host) and candidate != host:
                out.add(candidate)
    return sorted(out)


def enumerate_hosts(host: str, *, limit: int = 100, timeout: float = 20.0,
                    fetch=None) -> list[str]:
    """Sub-domains of host from certificate transparency, capped and sorted."""
    if not host or "." not in host:
        return []
    fetcher = fetch or _default_fetch
    url = CRTSH.format(host=urllib.parse.quote(host))
    try:
        payload = fetcher(url, timeout)
    except Exception as exc:  # noqa: S110 - a failed lookup is not an empty answer
        from lowhunt.utils import LOG

        LOG.warning("sub-domain lookup failed for %s: %s", host, exc)
        return []
    return parse_crtsh(payload, host)[:limit]


#: Kept as a compatibility alias: the name reads well at the call site
#: (subdomain.enumerate(host)) even though it shadows a builtin inside this module.
def enumerate(host: str, **kwargs) -> list[str]:  # noqa: A001
    return enumerate_hosts(host, **kwargs)


__all__ = ["CRTSH", "enumerate", "enumerate_hosts", "parse_crtsh"]