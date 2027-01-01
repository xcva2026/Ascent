"""Server-side request forgery, proven with a loopback callback.

The scanner cannot watch a remote collaborator, so it brings its own: a tiny HTTP
listener on 127.0.0.1 with a random port and a per-run token in the path. A
parameter that makes the *server* fetch our URL produces a hit on that listener,
which is proof, not inference.

Two findings come out of this module:

* SSRF (HIGH, confirmed) - the target fetched the loopback URL we supplied;
* file-scheme read (HIGH, confirmed) - a file:// URL returned a system file, which
  is the same missing-validation bug with a shorter path to secrets.

The listener is started per target, not per page, and is torn down in a finally.
Nothing is sent to a third party: the "attacker host" is the machine running the
scan, on loopback.
"""

from __future__ import annotations

import asyncio
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from lowhunt.checks.base import CheckContext, CheckMeta, ObservationCheck, register
from lowhunt.inject import (
    LFI_SIGNATURES,
    baseline_text,
    budget_for,
    page_budget,
    find_signature,
    injectable,
    looks_urlish,
    quote_of,
)
from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity
from lowhunt.utils import LOG, with_params


class _Sink(BaseHTTPRequestHandler):
    hits: list[str] = []

    def log_message(self, *args):
        pass

    def do_GET(self) -> None:  # noqa: N802
        type(self).hits.append(self.path)
        body = b"lowhunt-ssrf-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Listener:
    def __init__(self) -> None:
        _Sink.hits = []
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Sink)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.port = self.server.server_address[1]

    def __enter__(self) -> "_Listener":
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()

    @property
    def hits(self) -> list[str]:
        return _Sink.hits


@register
class ServerSideRequestForgeryCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SRF-001",
        name="Server-side request forgery via a URL parameter",
        severity=Severity.HIGH,
        summary=(
            "A parameter that carries a URL is fetched by the server without "
            "validation. The probe points it at a listener on loopback and the "
            "listener receives the request, which proves the server performed the "
            "fetch. From there the same primitive reaches internal services and, on "
            "cloud hosts, the metadata endpoint."
        ),
        remediation=(
            "Allow-list destination hosts and schemes, resolve the name first and "
            "refuse private/link-local ranges, disable redirects, and require an "
            "authenticated gateway for internal calls. Block 169.254.169.254 at the "
            "network layer as defence in depth."
        ),
        cwe=("CWE-918",),
        owasp=("A10:2021",),
        tags=("ssrf", "injection", "network"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        values = dict(parse_qsl(urlsplit(subject.url).query, keep_blank_values=True))
        candidates = [n for n in names if looks_urlish(n, values.get(n, ""))]
        if not candidates:
            return []
        # Per page, under a ceiling: a single counter per target was spent by the
        # first parameterised pages the crawl reached, so the page that actually
        # carried the fetch helper was often never probed.
        budget = page_budget(ctx, "ssrf", subject.url, 3)
        if not budget.take():
            return []

        token = ctx.fresh_token("ssrf")
        with _Listener() as listener:
            callback = "http://127.0.0.1:" + str(listener.port) + "/" + token
            for name in candidates:
                try:
                    snap = await ctx.get(
                        with_params(subject.url, {name: callback}), cache=False
                    )
                except Exception as exc:  # a proxy or a substituting transport can raise
                    LOG.debug("ssrf loopback probe failed: %s", exc)
                    snap = None
                await asyncio.sleep(0.5)
                if any(token in hit for hit in listener.hits):
                    return [self.finding(
                        url=subject.url,
                        summary=(
                            "Parameter " + name + " made the server fetch a URL on "
                            "loopback; the listener received the callback."
                        ),
                        confidence=Confidence.CONFIRMED,
                        evidence=Evidence(
                            request=(snap.request.render() if snap else "GET " + subject.url),
                            response="listener hits:\n" + "\n".join(listener.hits[:5]),
                            matched=(callback,),
                            note="server-side fetch proven by an actual callback",
                        ),
                        slot="ssrf:" + name,
                        title="Server-side request forgery in " + name,
                    )]
                # file:// is the same missing validation with a shorter path to secrets
                try:
                    file_snap = await ctx.get(
                        with_params(subject.url, {name: "file:///etc/passwd"}), cache=False
                    )
                except Exception as exc:
                    LOG.debug("ssrf file probe failed: %s", exc)
                    file_snap = None
                body = baseline_text(file_snap)
                found = find_signature(body, LFI_SIGNATURES) if body else None
                if found:
                    label, matched = found
                    return [self.finding(
                        url=subject.url,
                        summary=(
                            "Parameter " + name + " accepted a file:// URL and "
                            "returned a " + label + " file."
                        ),
                        confidence=Confidence.CONFIRMED,
                        evidence=Evidence(
                            request=file_snap.request.render(),
                            response=quote_of(body, matched) or matched,
                            matched=("file:///etc/passwd", matched),
                            note="file scheme honoured by the fetch helper",
                        ),
                        slot="ssrf-file:" + name,
                        title="SSRF with file scheme in " + name,
                    )]
        return []




@register
class CloudMetadataCheck(ObservationCheck):
    meta = CheckMeta(
        id="LH-SRF-002",
        name="SSRF reaches the cloud metadata endpoint",
        severity=Severity.HIGH,
        summary=(
            "A URL parameter accepts the link-local metadata address and returns its "
            "content. On a cloud instance that response contains instance identity, "
            "IAM credentials and user-data, which usually means full account access "
            "rather than one leaked secret."
        ),
        remediation=(
            "Block 169.254.169.254 at the network layer (and enable IMDSv2 where the "
            "provider offers it), then fix the fetch helper: allow-list schemes and "
            "hosts, resolve names first, and refuse private/link-local ranges."
        ),
        cwe=("CWE-918",),
        owasp=("A10:2021",),
        tags=("ssrf", "cloud", "secrets"),
        cost=3,
    )

    MARKERS = ("ami-id", "instance-id", "iam/", "placement/", "user-data")

    async def run(self, ctx: CheckContext, subject: Observation) -> Iterable[Finding]:
        names = injectable(subject, max_params=max(1, ctx.config.max_params_per_url))
        if not names:
            return []
        values = dict(parse_qsl(urlsplit(subject.url).query, keep_blank_values=True))
        candidates = [n for n in names if looks_urlish(n, values.get(n, ""))]
        if not candidates:
            return []
        budget = page_budget(ctx, "ssrf-metadata", subject.url, 2)
        if not budget.take():
            return []
        target = "http://169.254.169.254/latest/meta-data/"
        for name in candidates:
            try:
                snap = await ctx.get(with_params(subject.url, {name: target}),
                                     cache=False, timeout=3)
            except Exception:
                continue
            body = baseline_text(snap, 20_000)
            if not body:
                continue
            hits = [marker for marker in self.MARKERS if marker in body]
            if not hits:
                continue
            return [self.finding(
                url=subject.url,
                summary=(
                    "The parameter fetched the cloud metadata endpoint and returned "
                    "instance data (" + hits[0] + ")."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render() if snap else "",
                    response=body[:300],
                    matched=(target, hits[0]),
                    note="link-local metadata markers in the response",
                ),
                slot="ssrf-metadata:" + name,
                title="Cloud metadata reachable via SSRF",
            )]
        return []


__all__ = ["CloudMetadataCheck", "ServerSideRequestForgeryCheck"]
