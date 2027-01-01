"""LH-TOK-004: a JWT signed with a guessable key, decided offline (A8)."""

from __future__ import annotations

import base64
import hmac
import json

from conftest import make_snapshot, run

from lowhunt.checks.tokens import JwtWeakKeyCheck
from lowhunt.models import Severity


def token(key: str, claims=None, alg: str = "HS256") -> str:
    def part(payload) -> str:
        raw = json.dumps(payload, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    header = part({"alg": alg, "typ": "JWT"})
    body = part(claims or {"sub": "alice"})
    signing_input = header + "." + body
    digest = hmac.new(key.encode(), signing_input.encode(), __import__("hashlib").sha256).digest()
    return signing_input + "." + base64.urlsafe_b64encode(digest).decode().rstrip("=")


def test_the_check_class_is_registered():
    assert JwtWeakKeyCheck.meta.id == "LH-TOK-004"


def check(body: str):
    snapshot = make_snapshot(url="https://example.com/app", body=body)

    return list(run(JwtWeakKeyCheck().run(None, snapshot)))


def test_a_weakly_signed_token_is_high_and_confirmed():
    findings = check("<script>var t = \"" + token("changeme") + "\";</script>")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity is Severity.HIGH
    assert finding.meta["weak_key"] == "changeme"
    assert finding.meta["alg"] == "HS256"


def test_a_strongly_signed_token_is_silent():
    assert check("<script>var t = \"" + token("a-32-byte-random-secret-value-here") + "\";</script>") == []


def test_a_page_without_a_token_is_silent():
    assert check("<html>nothing here</html>") == []


def test_the_same_token_twice_is_reported_once():
    sample = token("secret")
    assert len(check(sample + " " + sample)) == 1
