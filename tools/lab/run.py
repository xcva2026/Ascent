"""Serve one WSTG family and report recall per declared defect.

The 45-defect lab proves the product end to end but says nothing per family. This
runner is the smaller, faster loop the 45 -> 110 expansion needs:

    python tools/lab/run.py SESS          # serve that family, scan it, score it
    python tools/lab/run.py SESS --keep   # leave the report behind for reading

A defect passes only when *every* check id it declares is present in the findings.
Partial credit is not reported: a row that half-fires is a row whose expectation is
wrong, and rounding that up is how a benchmark starts lying.

Exit code is 1 when anything is missing, so it can gate a commit.
"""

from __future__ import annotations

import argparse
import ssl
import tempfile
import inspect
import glob
import json
import os
import pathlib
import socket
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOOLS = pathlib.Path(__file__).resolve().parent.parent
ROOT = TOOLS.parent
# A family may import product code (the EXP family is generated from the
# catalogue), so the repo root goes on the path next to tools/.
for _path in (str(ROOT), str(TOOLS)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from lab.fixtures import FAMILIES

#: A 404 is part of the same deployment, so it carries the family's headers too.
#: Without that, every unprobed path answers bare HTML and the missing-header
#: rules fire on the 404s instead of on the page under test.
NOT_FOUND = (404, "<html><body>not found</body></html>", ())

#: The accept value for the fixed key this lab answers. A real server computes it
#: from the client key; the lab answers 101 for any key because the rule under test
#: is the origin check, not the acceptance handshake.
ACCEPT = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def _handler(module):
    routes = getattr(module, "ROUTES", {})
    #: path -> (status, headers). Only families that plant a method defect need it.
    options = getattr(module, "OPTIONS_ROUTES", {})
    #: path -> (status, body, headers) for TRACE; a lab may echo the request back
    traces = getattr(module, "TRACE_ROUTES", {})
    #: paths a family wants answered as a WebSocket upgrade
    ws_routes = tuple(getattr(module, "WS_ROUTES", ()))
    #: the deployment's baseline headers, applied to unmatched paths as well
    default_headers = tuple(getattr(module, "DEFAULT_HEADERS", ()))
    # a family may need the request headers (identity cookies); ask once, not per request
    wants_headers = False
    _dyn = getattr(module, "handle", None)
    if _dyn is not None:
        try:
            wants_headers = len(inspect.signature(_dyn).parameters) >= 3
        except (TypeError, ValueError):
            wants_headers = False

    class Lab(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def version_string(self):
            # The default banner is "BaseHTTP/0.x Python/3.10" and trips the
            # version-disclosure rule on every response, which would drown the
            # family under test in noise it did not plant. A route that wants a
            # banner sets one, and that wins - otherwise the rule could never be
            # exercised here at all.
            return getattr(self, "_banner", "lab")

        def log_message(self, *args):
            pass

        def _send(self, status, body, headers):
            data = body.encode("utf-8")
            for name, value in headers:
                if name.lower() == "server":
                    self._banner = value        # one Server header, never two
            self.send_response(status)
            for name, value in headers:
                if name.lower() == "server":
                    continue
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            parsed = urlsplit(self.path)
            path = parsed.path
            #: A family that plants a WebSocket defect declares the path here. The
            #: upgrade is answered by hand because a 101 carries no body, and _send
            #: always writes one.
            if (path in ws_routes
                    and (self.headers.get("Upgrade") or "").lower() == "websocket"):
                self.send_response(101, "Switching Protocols")
                self.send_header("Upgrade", "websocket")
                self.send_header("Connection", "Upgrade")
                self.send_header("Sec-WebSocket-Accept", ACCEPT)
                self.end_headers()
                return
            # A family may answer from the query string: an echo endpoint cannot be
            # a static route, and half the reflection rules exist to test exactly
            # that. Returning None falls back to the static table.
            dynamic = getattr(module, "handle", None)
            # A family that answered for itself declared its full header set; adding
            # the defaults on top would send Cache-Control twice and the rules read
            # the first one - which is how a planted cache defect went unnoticed.
            if dynamic is not None:
                if wants_headers:
                    answer = dynamic(path, parse_qs(parsed.query), dict(self.headers))
                else:
                    answer = dynamic(path, parse_qs(parsed.query))
                if answer is not None:
                    status, body, headers = answer
                    self._send(status, body, headers)
                    return
            if path in routes:
                status, body, headers = routes[path]
                self._send(status, body, headers)
                return
            status, body, headers = NOT_FOUND
            self._send(status, body, default_headers + tuple(headers))

        def do_OPTIONS(self):
            path = self.path.split("?")[0]
            status, headers = options.get(path, (405, (("Allow", "GET"),)))
            self._send(status, "", headers)

        def do_TRACE(self):
            # A real TRACE echoes the request back verbatim - that is the whole
            # defect. A static body cannot contain the probe header the rule sends,
            # so the echo has to be built from the live request.
            if not getattr(module, "ECHO_TRACE", False):
                self._send(405, "", (("Allow", "GET, HEAD, POST, OPTIONS"),))
                return
            lines = ["%s %s %s" % (self.command, self.path, self.request_version)]
            lines.extend("%s: %s" % (key, value) for key, value in self.headers.items())
            body = "\r\n".join(lines) + "\r\n\r\n"
            self._send(200, body, (("Content-Type", "message/http"),))

        def do_PUT(self):
            # Only a family that opts in can be written to; everything else answers
            # 501, which is what a real server that does not implement PUT would do.
            parsed = urlsplit(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            writer = getattr(module, "handle_put", None)
            if writer is None:
                self._send(501, "", (("Allow", "GET, HEAD, POST, OPTIONS"),))
                return
            answer = writer(parsed.path, raw)
            if answer is None:
                self._send(501, "", (("Allow", "GET, HEAD, POST, OPTIONS"),))
                return
            status, body, headers = answer
            self._send(status, body, headers)

        def do_DELETE(self):
            parsed = urlsplit(self.path)
            remover = getattr(module, "handle_delete", None)
            if remover is None:
                self._send(501, "", (("Allow", "GET, HEAD, POST, OPTIONS"),))
                return
            answer = remover(parsed.path)
            if answer is None:
                self._send(501, "", (("Allow", "GET, HEAD, POST, OPTIONS"),))
                return
            status, body, headers = answer
            self._send(status, body, headers)

        def do_POST(self):
            parsed = urlsplit(self.path)
            # A request carrying both framings is answered twice on purpose: that is
            # the only observable that distinguishes smuggling from a merely
            # ambiguous configuration, and no honest fixture can fake it any other way.
            if (parsed.path == "/smuggle"
                    and self.headers.get("Content-Length")
                    and self.headers.get("Transfer-Encoding")):
                first = ("HTTP/1.1 200 OK" + chr(13) + chr(10) + "Content-Length: 0"
                         + chr(13) + chr(10) + chr(13) + chr(10))
                second = ("HTTP/1.1 404 Not Found" + chr(13) + chr(10) + "Content-Length: 0"
                          + chr(13) + chr(10) + chr(13) + chr(10))
                self.wfile.write((first + second).encode("latin-1"))
                self.wfile.flush()
                self.close_connection = True
                return
            length = int(self.headers.get("Content-Length") or 0)
            body_bytes = self.rfile.read(length) if length else b""
            # The text view is what form parsing and XML handlers want; the bytes are
            # kept for the one handler that has to read a binary body.
            raw = body_bytes.decode("utf-8", "replace") if length else ""
            form = parse_qs(raw)
            # A family may want the raw body: an XML parser resolves entities from the
            # document itself, and parse_qs would hand it nonsense.
            xml_handler = getattr(module, "handle_xml", None)
            if xml_handler is not None and "xml" in (self.headers.get("Content-Type") or ""):
                answer = xml_handler(parsed.path, raw)
                if answer is not None:
                    status, body, headers = answer
                    self._send(status, body, headers)
                    return
            poster = getattr(module, "handle_post", None)
            if poster is None:
                self._send(405, "", (("Allow", "GET"),))
                return
            # A three-argument handler wants the raw body as well: multipart uploads
            # are not form fields, and a lab that cannot read the bytes cannot prove
            # that a file was stored.
            # A four-argument handler also wants the request headers: session
            # fixation is decided entirely by the cookie the client brought.
            wanted = len(inspect.signature(poster).parameters)
            if wanted >= 5:
                # A binary body (a zip, an image) cannot survive a utf-8 decode: the
                # handler that parses it needs the bytes, not the text.
                answer = poster(parsed.path, form, raw, dict(self.headers), body_bytes)
            elif wanted >= 4:
                answer = poster(parsed.path, form, raw, dict(self.headers))
            elif wanted >= 3:
                answer = poster(parsed.path, form, raw)
            else:
                answer = poster(parsed.path, form)
            if answer is None:
                self._send(405, "", (("Allow", "GET"),))
                return
            status, body, headers = answer
            self._send(status, body, headers)

    return Lab


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait(port: int, seconds: float = 8.0) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _write_config(path: pathlib.Path, port: int) -> pathlib.Path:
    """The auth block the ATHN family needs: one login, one protected page."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "targets: [http://127.0.0.1:%d]\n"
        "auth:\n"
        "  login_url: /login\n"
        "  username: alice\n"
        "  password: hunter2\n"
        "  success_marker: Signed in\n"
        "  protected_paths: [/account, /private, /session-area]\n"
        "  logout_url: /logout\n" % port,
        encoding="utf-8",
    )
    return path


def _write_identity_config(path: pathlib.Path, port: int) -> pathlib.Path:
    """Two identities and the resources they must not share (ATHZ)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "targets: [http://127.0.0.1:%d]\n"
        "auth:\n"
        "  identities:\n"
        "    - name: alice\n"
        "      cookie: session=alice\n"
        "    - name: bob\n"
        "      cookie: session=bob\n"
        "  idor_paths: [/orders/1, /invoices/7]\n" % port,
        encoding="utf-8",
    )
    return path


def _make_cert() -> tuple[str, str]:
    """A self-signed certificate that expires in a week.

    Two planted facts in one object, because a lab cannot buy a CA: the chain is
    untrusted (TLS-001) and the leaf is about to expire (TLS-005).
    """
    import datetime as dt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.local")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=7))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(
            __import__("ipaddress").ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    folder = tempfile.mkdtemp(prefix="lab-tls-")
    cert_path = folder + "/cert.pem"
    key_path = folder + "/key.pem"
    with open(cert_path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as handle:
        handle.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    return cert_path, key_path


def _scan(port: int, out: pathlib.Path, config: pathlib.Path | None = None,
          tls: bool = False, aggressive: bool = False,
          timing: bool = False, concurrency: int = 1) -> pathlib.Path | None:
    scheme = "https" if tls else "http"
    #: concurrency 1 keeps the lab deterministic. At the default parallelism the
    #: SSRF callback races the in-flight page checks and SRF-001 misses roughly half
    #: the time - that is a property of the scanner's timing, not of the target, so
    #: a benchmark has to hold it still before it can measure anything.
    argv = [sys.executable, "-m", "lowhunt", "scan",
            "-u", "%s://127.0.0.1:%d" % (scheme, port),
            "--profile", "standard", "--concurrency", str(max(1, concurrency)),
            # A hard cap smaller than the fixture's own route count silently stops
            # crawling, which turns "the rule broke" into "the page was never fetched".
            "--max-pages", "40",
            "--max-requests", "20000", "-o", str(out), "-q"]
    if tls:
        argv.append("--insecure")
    if aggressive:
        argv.append("--aggressive")
    if timing:
        argv.append("--timing")
    if config is not None:
        argv.extend(["--config", str(config)])
    proc = subprocess.run(
        argv,
        cwd=str(TOOLS.parent), capture_output=True, text=True, encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        print("scan exited %d: %s" % (proc.returncode, (proc.stderr or "")[-400:]))
        return None
    reports = glob.glob(str(out / "*.json"))
    if not reports:
        return None
    # by mtime, not by name: report names start with the port, so sorting by name
    # picks whichever run happened to draw the highest port.
    return pathlib.Path(max(reports, key=lambda p: pathlib.Path(p).stat().st_mtime))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="serve and score one WSTG family")
    parser.add_argument("family", help="one of: " + ", ".join(sorted(FAMILIES)))
    parser.add_argument("--serve", type=int, default=0, help="internal: serve only")
    parser.add_argument("--keep", action="store_true", help="keep the report")
    parser.add_argument("--auth", action="store_true",
                        help="log in before scanning (families with a protected page)")
    parser.add_argument("--identities", action="store_true",
                        help="configure two identities and IDOR paths (ATHZ)")
    parser.add_argument("--tls", action="store_true",
                        help="serve over HTTPS with a self-signed certificate (CRYP)")
    parser.add_argument("--timing", action="store_true",
                        help="let the scanner run the time-based probes (slow)")
    parser.add_argument("--aggressive", action="store_true",
                        help="let the scanner send write-shaped probes (XXE, PUT/DELETE)")
    args = parser.parse_args(argv)

    code = args.family.upper()
    if code not in FAMILIES:
        print("unknown family %s (have: %s)" % (code, ", ".join(sorted(FAMILIES))))
        return 2
    module = FAMILIES[code]

    if args.serve:
        server = ThreadingHTTPServer(("127.0.0.1", args.serve), _handler(module))
        if args.tls:
            cert, key = _make_cert()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
        return 0

    defects = tuple(d for d in module.DEFECTS if d.milestone == "seeded")
    #: rows a switch gates. Counting them without the switch would report a miss the
    #: operator cannot act on, so they are skipped - loudly, never silently.
    assert_switch = {"LAB-INPV-012": args.aggressive, "LAB-BUSL-006": args.aggressive,
                     "LAB-INPV-013": args.timing, "LAB-INPV-023": args.aggressive}
    skipped = [d.id for d in defects if not assert_switch.get(d.id, True)]
    if skipped:
        defects = tuple(d for d in defects if d.id not in skipped)
        print("skipping %s (its switch was not given)" % ", ".join(skipped))
    if not defects:
        print("%s has no seeded defect yet (planned: %d)" % (code, len(module.DEFECTS)))
        return 2
    if not getattr(module, "ROUTES", None):
        print("%s declares seeded defects but no ROUTES" % code)
        return 2

    if args.tls:
        #: Fail here, not as a silent DEVNULL death of the serve subprocess:
        #: the certificate builder imports cryptography, a lab extra, not a
        #: runtime dependency. A missing package must name itself.
        try:
            import cryptography  # noqa: F401
        except ModuleNotFoundError:
            print("the TLS lab needs the 'cryptography' package"
                  " (pip install 'ascent-b3[lab]')")
            return 2

    out = TOOLS.parent / "reports" / ("lab-" + code.lower())
    port = _free_port()
    serve_argv = [sys.executable, __file__, code, "--serve", str(port)]
    if args.tls:
        serve_argv.append("--tls")
    lab = subprocess.Popen(serve_argv,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not _wait(port):
            print("lab did not come up on port %d" % port)
            return 2
        config = None
        if args.auth:
            config = _write_config(out.parent / ("lab-%s.yaml" % code.lower()), port)
        if args.identities:
            config = _write_identity_config(
                out.parent / ("lab-%s-identities.yaml" % code.lower()), port)
        dns_fixture = getattr(module, "DNS_FIXTURE", None)
        if dns_fixture:
            #: Lab-only seam: the resolver reads this map instead of asking a real
            #: nameserver, which is the only way to have a dangling CNAME offline.
            fixture_path = out.parent / ("lab-%s-dns.json" % code.lower())
            fixture_path.write_text(json.dumps(dns_fixture), encoding="utf-8")
            os.environ["LOWHUNT_DNS_FIXTURE"] = str(fixture_path)
        report = _scan(port, out, config, tls=args.tls, aggressive=args.aggressive,
                       timing=args.timing,
                       concurrency=int(getattr(module, "NEEDS_CONCURRENCY", 1)))
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=5)
        except subprocess.TimeoutExpired:
            lab.kill()
    if report is None:
        print("no report produced")
        return 2

    payload = json.loads(report.read_text(encoding="utf-8"))
    data = payload[0] if isinstance(payload, list) else payload
    found = {f.get("check") for f in (data.get("findings") or [])}

    passed = [d for d in defects if set(d.expects) <= found]
    missed = [d for d in defects if not set(d.expects) <= found]
    print("%s · pages %d · defects %d · passed %d · recall %.0f%%"
          % (code, data["stats"]["pages"], len(defects), len(passed),
             100.0 * len(passed) / len(defects)))
    for defect in missed:
        absent = sorted(set(defect.expects) - found)
        print("  MISS %s %s -> %s" % (defect.id, defect.path, ", ".join(absent)))
    extra = sorted(found - {i for d in defects for i in d.expects})
    if extra:
        print("  also fired: %s" % ", ".join(extra))
    if not args.keep:
        for path in out.glob("*.json"):
            path.unlink()
    return 0 if not missed else 1


if __name__ == "__main__":
    raise SystemExit(main())
