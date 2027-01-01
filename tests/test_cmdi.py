"""Command injection: only output counts as evidence."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from conftest import FakeTransport, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.cmdi import (
    ID_OUTPUT,
    SEPARATORS,
    CommandInjectionCheck,
    echo_payload,
)
from lowhunt.config import ScanConfig
from lowhunt.models import Confidence, Observation, Severity, Target
from lowhunt.scope import Scope

SITE = "https://tools.example.com"


def test_every_separator_is_paired_with_the_same_echo() -> None:
    for separator in SEPARATORS:
        assert echo_payload(separator, "lhcx") == separator + "echo lhcx"


def test_the_id_pattern_needs_both_uid_and_gid() -> None:
    assert ID_OUTPUT.search("uid=33(www-data) gid=33(www-data) groups=33")
    assert not ID_OUTPUT.search("the uid=33 user has no group")
    assert not ID_OUTPUT.search("<p>uid numbering scheme</p>")


def observe(url: str, body: str) -> Observation:
    return Observation(url=url, snapshot=make_snapshot(
        url=url, body=body, headers={"Content-Type": "text/html; charset=utf-8"}))


def scan(body: str, handler):
    target = Target.parse(SITE)
    url = SITE + "/ping?host=1"
    ctx = CheckContext(ScanConfig(targets=[SITE], rate=0),
                       FakeTransport(handler),  # type: ignore[arg-type]
                       target, Scope.from_target(target))
    return run(CommandInjectionCheck().run(ctx, observe(url, body)))


def echoing_shell(url: str, kwargs):
    """A sink that runs the value: an echo comes back, nothing else does."""
    value = (parse_qs(urlsplit(url).query).get("host") or [""])[0]
    if "echo " in value:
        token = value.split("echo ", 1)[1].split()[0]
        return make_snapshot(url=url, body="<pre>" + token + "</pre>",
                             headers={"Content-Type": "text/html"})
    return make_snapshot(url=url, body="<html><body>ping ok</body></html>",
                         headers={"Content-Type": "text/html"})


def test_an_echoed_token_is_proof_of_execution() -> None:
    findings = scan("<html><body>ping ok</body></html>", echoing_shell)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence is Confidence.CONFIRMED
    assert "host" in findings[0].title


def test_the_id_output_is_proof_too() -> None:
    def handler(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("host") or [""])[0]
        if value.endswith("id"):
            return make_snapshot(url=url,
                                 body="<pre>uid=33(www-data) gid=33(www-data)</pre>",
                                 headers={"Content-Type": "text/html"})
        return make_snapshot(url=url, body="<html><body>ok</body></html>",
                             headers={"Content-Type": "text/html"})

    findings = scan("<html><body>ok</body></html>", handler)
    assert findings and "id output" in findings[0].title


def test_a_page_that_ignores_the_payload_reports_nothing() -> None:
    findings = scan(
        "<html><body>ping ok</body></html>",
        lambda url, kw: make_snapshot(url=url, body="<html><body>ping ok</body></html>",
                                      headers={"Content-Type": "text/html"}),
    )
    assert findings == []


def test_echoing_the_payload_back_is_not_the_same_as_executing_it() -> None:
    # A sink that reflects the value verbatim contains the token, because the token
    # is inside the payload. The shell prints the token alone; the separator and the
    # word echo stay behind. That difference is the whole test.
    def reflect(url, kwargs):
        value = (parse_qs(urlsplit(url).query).get("host") or [""])[0]
        return make_snapshot(url=url, body="<pre>" + value + "</pre>",
                             headers={"Content-Type": "text/html"})

    findings = scan("<html><body>ping ok</body></html>", reflect)
    assert findings == []

def test_a_baseline_that_already_contains_the_token_is_not_evidence() -> None:
    # The token is generated per request, so this can only happen when the page
    # itself prints it. The guard checks the baseline before probing.
    findings = scan("<html><body>lhcdeadbeef</body></html>", echoing_shell)
    assert all(f.meta.get("matched") != ("lhcdeadbeef",) for f in findings)


def test_the_check_declares_its_identity() -> None:
    assert CommandInjectionCheck.meta.id == "LH-CMDI-001"
    assert CommandInjectionCheck.meta.severity is Severity.HIGH
    assert "cmdi" in CommandInjectionCheck.meta.tags
