"""WSTG-CRYP: cryptography in transit.

The only family that needs a TLS listener. A lab cannot buy a CA, so the certificate is
self-signed and expires in a week - two planted facts in one object, which is why
TLS-001 and TLS-005 both fire and both are declared.

TLS-003 (1.0/1.1 accepted) and TLS-004 (weak cipher) are NOT planted: this build of
Python and OpenSSL refuses to negotiate them, so declaring them would be a test that
can never pass. They stay out of the family rather than in it as theatre.

The mixed-content rows are the ordinary ones: an HTTPS page that still loads a script
over http:// and a form that posts to http://.

Roadmap: served by tools/lab/run.py --tls.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for CRYP.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE

DEFAULT_HEADERS = BASE

HOME = """<html><body><h1>secure portal</h1>
<ul><li><a href="/mixed">dashboard</a></li>
<li><a href="/transfer">transfer</a></li>
<li><a href="/cookie">portal</a></li>
<li><a href="/hsts-weak">status</a></li>
<li><a href="/cors-http">api</a></li></ul></body></html>"""

#: An HTTPS page pulling script over plaintext: one injected tag and the whole page
#: is only as private as the weakest subresource.
MIXED = """<html><body><h1>dashboard</h1>
<script src="http://cdn.example.test/app.js"></script>
<p>charts loading…</p></body></html>"""

#: A money form whose action is plaintext. The page is HTTPS, the POST is not.
TRANSFER = """<html><body><h1>transfer</h1>
<form method="post" action="http://pay.example.test/transfer">
  <input name="iban"><input name="amount">
  <button type="submit">send</button>
</form></body></html>"""

DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-CRYP-001",
        family="WSTG-CRYP",
        path="/",
        expects=("LH-TLS-001",),
        summary="self-signed certificate, chain cannot be trusted",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-002",
        family="WSTG-CRYP",
        path="/",
        expects=("LH-TLS-005",),
        summary="leaf certificate expires within seven days",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-003",
        family="WSTG-CRYP",
        path="/mixed",
        expects=("LH-MIX-001",),
        summary="HTTPS page loads a script over plaintext",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-005",
        family="WSTG-CRYP",
        path="/cookie",
        expects=("LH-CKI-001",),
        summary="HTTPS page sets a cookie without Secure",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-006",
        family="WSTG-CRYP",
        path="/",
        expects=("LH-HDR-001",),
        summary="no Strict-Transport-Security on an HTTPS site",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-007",
        family="WSTG-CRYP",
        path="/hsts-weak",
        expects=("LH-HDR-002",),
        summary="HSTS max-age of ten minutes",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-008",
        family="WSTG-CRYP",
        path="/cors-http",
        expects=("LH-COR-005",),
        summary="CORS grant handed to a plaintext origin",
        milestone="seeded",
    ),
    Defect(
        id="LAB-CRYP-004",
        family="WSTG-CRYP",
        path="/transfer",
        expects=("LH-MIX-002",),
        summary="HTTPS page posts a form to plaintext",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    "/mixed": (200, MIXED, BASE),
    "/transfer": (200, TRANSFER, BASE),
    #: A session cookie without Secure on an HTTPS origin: one downgrade away
    #: from being sent in clear.
    "/cookie": (
        200,
        "<html><body>portal</body></html>",
        BASE + (("Set-Cookie", "sid=8f14e45fceea; Path=/; HttpOnly; SameSite=Lax"),),
    ),
    #: HSTS present, but ten minutes is not a protection.
    "/hsts-weak": (
        200,
        "<html><body>status</body></html>",
        BASE + (("Strict-Transport-Security", "max-age=600"),),
    ),
    #: An HTTPS page handing a grant to a plaintext origin.
    "/cors-http": (
        200,
        '{"ok": true}',
        (("Content-Type", "application/json"),
         ("Access-Control-Allow-Origin", "http://plain.example.test"),
         ("Vary", "Origin"), ("Cache-Control", "no-store")),
    ),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES"]
