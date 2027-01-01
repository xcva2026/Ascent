"""What can this machine actually do?

Every capability question in this project has ended the same way: "the code supports
it, this environment does not". TLS 1.0 negotiation, socks5, CDP, a real DNS zone - each
one cost a debugging session to discover, and each discovery was written into a
handover note that the next session then had to trust.

This module asks the environment directly, and prints the evidence next to the verdict.
A probe that cannot run is not a failure of the tool; it is a fact about the machine,
and it is reported as "unavailable" with the reason.
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import socket
import ssl
import sys
import threading
from dataclasses import dataclass
from typing import Callable
from urllib.request import urlopen

__all__ = ["Probe", "PROBES", "run", "summary"]

#: A public host used only to test whether this machine can leave the network at all.
CANARY_HOST = "example.com"


@dataclass
class Probe:
    name: str
    ok: bool              # did the probe succeed, not "does it matter"
    detail: str
    matters: str = ""
    required: bool = False

    def as_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "required": self.required,
                "detail": self.detail, "matters": self.matters}


def _timebox(function: Callable[[], str], seconds: float) -> str:
    """Run a blocking probe in a thread so one dead network cannot stall the report."""
    box: dict[str, object] = {}

    def wrapper() -> None:
        try:
            box["value"] = function()
        except Exception as error:  # noqa: BLE001 - carried out and re-raised below
            box["error"] = error

    thread = threading.Thread(target=wrapper, daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise TimeoutError("no answer in %.1fs" % seconds)
    if "error" in box:
        # A probe that failed inside the thread must fail here too; returning its
        # message as a value made "socksio not installed" read as a healthy result.
        raise box["error"]  # type: ignore[misc]
    return str(box.get("value", ""))


def _python() -> str:
    return "%d.%d.%d on %s" % (sys.version_info.major, sys.version_info.minor,
                               sys.version_info.micro, sys.platform)


def _dns() -> str:
    infos = socket.getaddrinfo(CANARY_HOST, 443, proto=socket.IPPROTO_TCP)
    return "%s resolves to %s" % (CANARY_HOST, infos[0][4][0])


def _tcp() -> str:
    with socket.create_connection((CANARY_HOST, 443), timeout=3) as sock:
        peer = sock.getpeername()
    return "connected to %s:%d" % (peer[0], peer[1])


def _tls() -> str:
    context = ssl.create_default_context()
    with socket.create_connection((CANARY_HOST, 443), timeout=3) as sock:
        with context.wrap_socket(sock, server_hostname=CANARY_HOST) as tls:
            version = tls.version()
            cipher = tls.cipher()[0] if tls.cipher() else "?"
    return "negotiated %s with %s" % (version, cipher)


def _socks() -> str:
    if importlib.util.find_spec("socksio") is None:
        raise RuntimeError("socksio not installed; socks5:// proxies will fail at request time")
    return "socksio present"


def _ollama() -> str:
    with urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as response:
        payload = json.loads(response.read().decode("utf-8"))
    names = [item.get("name") for item in payload.get("models") or []]
    return "%d model(s): %s" % (len(names), ", ".join(str(n) for n in names[:3]))


def _browser() -> str:
    for candidate in ("msedge", "chrome", "chromium", "google-chrome"):
        path = shutil.which(candidate)
        if path:
            return "found " + path
    for guess in (r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                  r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if pathlib.Path(guess).is_file():
            return "found " + guess
    raise RuntimeError("no Chromium-family browser on PATH or in the usual places")


def _docker() -> str:
    path = shutil.which("docker")
    if not path:
        raise RuntimeError("docker not on PATH; the DBMS signature lab cannot be rebuilt")
    return "found " + path


def _knowledge() -> str:
    from lowhunt import kb

    stats = kb.stats()
    counts = stats.get("counts") or {}
    return "%d file(s), cve %s, tech %s" % (
        len(counts), counts.get("cve"), counts.get("tech"))


def _store() -> str:
    from lowhunt import store

    path = pathlib.Path(store.DEFAULT_PATH)
    if not path.is_file():
        # A missing store is a state, not an error: report the absolute path so
        # the user can see where it will be created, and how to populate it.
        return ("%s (not created yet; run 'lowhunt db import',"
                " or 'run.py db import' in a source checkout)") % path
    return "%s (%.1f MB)" % (path, path.stat().st_size / 1e6)


#: name, callable, is "unavailable" a problem, why it matters
PROBES: tuple[tuple[str, Callable[[], str], bool, str], ...] = (
    ("python", _python, True, "the runtime everything else runs on"),
    ("dns", _dns, False, "subdomain and takeover checks need to resolve names"),
    ("tcp-443", _tcp, False, "no outbound TCP means real-site scans cannot run"),
    ("tls", _tls, False, "certificate and protocol checks need a handshake"),
    ("socks5", _socks, False, "proxy pools accept socks5 only when socksio exists"),
    ("ollama", _ollama, False, "the local-model layers need this endpoint"),
    ("browser", _browser, False, "--render and DOM checks need a browser"),
    ("docker", _docker, False, "rebuilding DBMS error signatures needs containers"),
    ("knowledge", _knowledge, True, "rules read fingerprints, CVEs and dictionaries"),
    ("store", _store, False, "history and feedback need the findings store"),
)


def run(probes: tuple | None = None) -> list[Probe]:
    """Every probe, one line each. A probe that raises becomes an unavailable row."""
    results: list[Probe] = []
    for name, function, required, matters in (probes or PROBES):
        try:
            detail = _timebox(function, 6.0)
            results.append(Probe(name=name, ok=True, detail=detail, matters=matters,
                                 required=required))
        except Exception as error:  # noqa: BLE001 - the reason is the whole point
            label = str(error) or type(error).__name__
            # ok is False even for an optional probe: "socks5 not installed" is not
            # "socks5 works". Whether it is a problem is what "required" answers.
            results.append(Probe(name=name, ok=False,
                                 detail="unavailable: " + label, matters=matters,
                                 required=required))
    return results


def summary(results: list[Probe]) -> dict:
    available = [probe.name for probe in results if probe.ok]
    unavailable = [probe.name for probe in results if not probe.ok]
    missing_required = [probe.name for probe in results
                        if not probe.ok and probe.required]
    return {"available": len(available), "unavailable": len(unavailable),
            "available_names": available, "unavailable_names": unavailable,
            "missing_required": missing_required}
