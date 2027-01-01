"""The three seams are typed, and a duck-typed double still satisfies them.

A Protocol that returns Any is a comment, not a contract. These tests pin the
return types so a future refactor cannot quietly widen them back to Any, and
they prove the test double qualifies without inheriting anything.
"""

from __future__ import annotations

import inspect

from conftest import FakeTransport

from lowhunt.protocols import (
    CheckProtocol,
    ReporterProtocol,
    TransportProtocol,
)
from lowhunt.report import JsonReporter
from lowhunt.checks.sqli import SqlInjectionCheck


def _returns(func) -> str:
    return str(inspect.signature(func).return_annotation)


def test_transport_protocol_returns_snapshots():
    for name in ("get", "head", "post", "request"):
        annotation = _returns(getattr(TransportProtocol, name))
        assert "Snapshot" in annotation, name + " returns " + annotation
        assert annotation != "Any"


def test_check_protocol_returns_findings():
    assert "Iterable" in _returns(CheckProtocol.run)


def test_reporter_protocol_returns_string():
    assert _returns(ReporterProtocol.render) in ("str",)


def test_doubles_satisfy_the_protocols_without_inheriting():
    transport = FakeTransport(lambda url, kwargs: None)
    assert isinstance(transport, TransportProtocol)
    assert isinstance(JsonReporter(), ReporterProtocol)
    assert isinstance(SqlInjectionCheck(), CheckProtocol)
