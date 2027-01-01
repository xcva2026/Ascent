"""JWT depth: what the token itself gives away (roadmap A8 groundwork).

Everything here is offline. A JWT that is signed with a guessable key is a
vulnerability that needs zero requests to prove: decode the token, try the
dictionary, and the signature either matches or it does not. That is why this
module never touches the transport - a check built on it cannot make a scan
louder, only more certain.

Scope, deliberately: HS256/HS384/HS512 only. RS256 key confusion needs a public
key the scanner does not have, and alg=none is already covered by LH-TOK-001.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

HEADER_ALGORITHMS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                     "HS512": hashlib.sha512}

#: short list on purpose: a scan should not spend a second on a rainbow table
DEFAULT_KEYS = (
    "secret", "password", "changeme", "jwt", "jwtsecret", "token", "key",
    "test", "dev", "development", "your-256-bit-secret", "s3cr3t", "admin",
    "lowhunt", "supersecret", "mysecret", "private", "default",
)


def _b64(part: str) -> bytes:
    padding = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + padding)


def decode(token: str) -> dict:
    """Split a compact JWT into header and claims; {} when it is not one.

    A token whose parts do not parse is not evidence of anything, so this returns
    an empty dict rather than raising: the caller decides whether silence means
    "no token" or "not a JWT".
    """
    parts = (token or "").split(".")
    if len(parts) != 3:
        return {}
    try:
        header = json.loads(_b64(parts[0]))
        claims = json.loads(_b64(parts[1]))
    except (ValueError, TypeError):
        return {}
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return {}
    return {"header": header, "claims": claims, "signing_input": parts[0] + "." + parts[1],
            "signature": parts[2]}


def verify(token: str, key: str) -> bool:
    """True when the signature is a valid HMAC under key for this algorithm."""
    parsed = decode(token)
    if not parsed:
        return False
    algorithm = str(parsed["header"].get("alg") or "").upper()
    digest = HEADER_ALGORITHMS.get(algorithm)
    if digest is None:
        return False
    expected = hmac.new(key.encode("utf-8"), parsed["signing_input"].encode("utf-8"),
                        digest).digest()
    try:
        given = _b64(parsed["signature"])
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, given)


def weak_keys(token: str, keys=DEFAULT_KEYS) -> list[str]:
    """Every key from the dictionary whose HMAC matches the token signature."""
    return [key for key in keys if verify(token, key)]


def inspect(token: str, keys=DEFAULT_KEYS) -> dict:
    """Header, claims and the keys that sign this token - all offline."""
    parsed = decode(token)
    if not parsed:
        return {}
    return {
        "alg": str(parsed["header"].get("alg") or ""),
        "kid": str(parsed["header"].get("kid") or ""),
        "claims": sorted(parsed["claims"]),
        "weak_keys": weak_keys(token, keys),
    }


__all__ = ["DEFAULT_KEYS", "HEADER_ALGORITHMS", "decode", "inspect", "verify",
           "weak_keys"]
