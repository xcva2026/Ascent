"""Offline JWT depth: weak signing keys, decided by HMAC alone (A8 groundwork).

No transport, no requests: a guessable key is proven by arithmetic, and a test
that needed a server would be testing the server instead.
"""

from __future__ import annotations

import base64
import hmac
import json

from lowhunt import jwtdepth


def token(claims: dict, key: str, alg: str = "HS256", kid: str = "") -> str:
    def part(payload: dict) -> str:
        raw = json.dumps(payload, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    header = {"alg": alg, "typ": "JWT"}
    if kid:
        header["kid"] = kid
    signing_input = part(header) + "." + part(claims)
    digest = jwtdepth.HEADER_ALGORITHMS[alg]
    signature = hmac.new(key.encode(), signing_input.encode(), digest).digest()
    return signing_input + "." + base64.urlsafe_b64encode(signature).decode().rstrip("=")


def test_a_dictionary_key_is_found():
    sample = token({"sub": "alice"}, "changeme")
    assert jwtdepth.weak_keys(sample) == ["changeme"]


def test_a_strong_key_is_not_in_the_dictionary():
    sample = token({"sub": "alice"}, "a-real-32-byte-key-with-entropy")
    assert jwtdepth.weak_keys(sample) == []


def test_the_algorithm_comes_from_the_header():
    sample = token({"sub": "alice"}, "secret", alg="HS512")
    assert jwtdepth.verify(sample, "secret") is True


def test_a_non_jwt_is_not_evidence():
    assert jwtdepth.decode("not-a-token") == {}
    assert jwtdepth.inspect("not-a-token") == {}


def test_inspect_reports_header_and_claims_without_a_request():
    sample = token({"sub": "alice", "role": "admin"}, "secret", kid="k1")
    info = jwtdepth.inspect(sample)
    assert info["alg"] == "HS256"
    assert info["kid"] == "k1"
    assert info["claims"] == ["role", "sub"]
    assert info["weak_keys"] == ["secret"]


def test_an_unsigned_token_is_not_verified():
    header = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(b'{"sub":"alice"}').decode().rstrip("=")
    assert jwtdepth.verify(header + "." + payload + ".", "secret") is False
