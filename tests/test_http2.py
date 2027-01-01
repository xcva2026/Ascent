"""HTTP/2 is offered only when the client can actually negotiate it."""

from __future__ import annotations

from lowhunt.config import ScanConfig
from lowhunt.transport import Transport


def test_http2_is_off_by_default() -> None:
    transport = Transport(ScanConfig(targets=["http://h"]))
    assert transport._client_kwargs(with_cookies=True).get("http2") in (False, None)


def test_http2_is_requested_when_the_flag_is_on() -> None:
    transport = Transport(ScanConfig(targets=["http://h"], http2=True))
    assert transport._client_kwargs(with_cookies=True).get("http2") is True


def test_a_missing_h2_package_falls_back_instead_of_pretending(monkeypatch) -> None:
    import builtins

    real_import = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name == "h2":
            raise ImportError("no h2 here")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    transport = Transport(ScanConfig(targets=["http://h"], http2=True))
    # No http2 key: httpx would otherwise silently speak HTTP/1.1 and the report
    # would claim a protocol that was never used.
    assert transport._client_kwargs(with_cookies=True).get("http2") is not True


def test_the_cli_flag_reaches_the_config() -> None:
    from lowhunt.cli.parser import build_parser

    args = build_parser().parse_args(["scan", "-u", "http://h", "--http2"])
    assert args.http2 is True
