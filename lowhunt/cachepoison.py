"""Cache poisoning: an unkeyed header that shows up in a cached response (A6).

A cache key is the request minus whatever the cache decides to ignore. When an
ignored header reaches the body or a redirect target, the next visitor gets the
poisoned copy. That is the whole defect, and it is decided from two responses plus
the cache headers - this module never writes a poisoned entry.
"""

from __future__ import annotations

PROBES = ("X-Forwarded-Host", "X-Forwarded-Scheme", "X-Original-URL",
          "X-Rewrite-URL", "X-Host", "Forwarded")

CACHE_MARKERS = ("age", "x-cache", "cf-cache-status", "x-proxy-cache", "via")


def cacheable(headers) -> bool:
    lowered = {str(k).lower(): str(v).lower() for k, v in dict(headers or {}).items()}
    if any(marker in lowered for marker in CACHE_MARKERS):
        return True
    control = lowered.get("cache-control", "")
    return "public" in control or "max-age" in control or "s-maxage" in control


def verdict(baseline_body: str, probed_body: str, token: str, headers):
    """(poisoned, why) - the token came back and the response may be cached."""
    if not token:
        return False, "no token to look for"
    if token in (baseline_body or ""):
        return False, "the baseline already contains the token; nothing was injected"
    if token not in (probed_body or ""):
        return False, "the header was not reflected, so the cache has nothing to store"
    if not cacheable(headers):
        return False, "the header is reflected, but no cache layer is advertised"
    return True, "the unkeyed header was reflected and the response is cacheable"


__all__ = ["CACHE_MARKERS", "PROBES", "cacheable", "verdict"]
