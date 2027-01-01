"""C2: the reproduce command must be copy-pasteable and honest.

Three properties matter more than the exact string:

* the method comes from the recorded request, not from a guess;
* a write probe carries a warning, because running it again writes again;
* nothing but method and URL is emitted - no cookie, no token, no header that
  would put a session into someone's shell history.
"""

from __future__ import annotations

from lowhunt import repro
from lowhunt.models import Evidence, Finding, Severity


def test_get_finding_yields_a_plain_curl():
    command, note = repro.command_for(url="https://example.com/.env",
                                      request="GET /.env HTTP/1.1")
    assert command == "curl -i 'https://example.com/.env'"
    assert note == ""


def test_write_probe_is_labelled():
    command, note = repro.command_for(url="https://example.com/probe",
                                      request="PUT /.lowhunt-probe-x HTTP/1.1")
    assert command.startswith("curl -i -X PUT ")
    assert "write probe" in note


def test_unknown_request_shape_defaults_to_get():
    assert repro.method_of("") == "GET"
    assert repro.method_of("garbage") == "GET"
    command, _ = repro.command_for(url="https://example.com/x", request="")
    assert "-X" not in command


def test_single_quotes_in_the_url_are_escaped():
    command, _ = repro.command_for(url="https://example.com/a'b", request="GET / HTTP/1.1")
    assert command.endswith("'https://example.com/a'\\''b'")


def test_no_url_means_no_command():
    assert repro.command_for(url="", request="GET / HTTP/1.1") == ("", "")


def test_finding_wrapper_reads_its_own_evidence():
    finding = Finding(
        check_id="LH-FIL-001", title="t", severity=Severity.LOW,
        url="https://example.com/.git/config", summary="s",
        evidence=Evidence(request="GET /.git/config HTTP/1.1"),
    )
    command, note = repro.for_finding(finding)
    assert "curl -i" in command and note == ""
