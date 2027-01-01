"""WSTG-BUSL: business logic.

Four rows that a scanner can prove from responses alone, without replaying a single
transaction: where a credential form points, whether a static extension still returns
the dynamic page (cache deception), whether cache headers contradict each other, and
which file types an upload form invites.

Nothing here submits an order or a coupon. The rule this family keeps: observation
only - if proving it needs a second transaction, it does not belong in a scanner.

Roadmap: served by tools/lab/run.py.
Depends on: lab.defects, fixtures.conf.BASE.
Blocks: the per-family recall number for BUSL.
"""

from __future__ import annotations

import re

from lab.defects import Defect
from lab.fixtures.conf import BASE, _without

#: BASE already sends one Cache-Control; a route that plants a cache defect has to
#: replace it, because two Cache-Control headers make the rule read the first one.
NO_CACHE = _without("Cache-Control")

DEFAULT_HEADERS = BASE

#: A race cannot be raced single-threaded: this family needs real in-flight overlap
#: for its coupon row to be provable, the same way ATHN needs --auth.
NEEDS_CONCURRENCY = 4

#: What the aggressive write probe left behind. A GET on /probe-state reports it, so
#: a test can prove the scan cleaned up after itself instead of trusting the log.
_WRITTEN: set[str] = set()


def handle_put(path: str, body: str):
    """Accept a write for any path, like an over-permissive static server."""
    _WRITTEN.add(path)
    return 201, "", BASE


def handle_delete(path: str):
    _WRITTEN.discard(path)
    return 204, "", BASE


OPTIONS_ROUTES = {
    "/": (204, (("Allow", "GET, HEAD, POST, OPTIONS, PUT, DELETE"),))
}

HOME = """<html><body><h1>shop</h1>
<ul><li><a href="/checkout">checkout</a></li>
<li><a href="/orders/2026">orders</a></li>
<li><a href="/coupon">coupon</a></li>
<li><a href="/redeem-page">redeem</a></li>
<li><a href="/cart">cart</a></li>
<li><a href="/upload">upload</a></li>
<li><a href="/probe-state">state</a></li></ul></body></html>"""

#: A credential form that posts to a third party. Either a hosted provider or a
#: skimmer - the rule's job is to make somebody look, not to decide which.
CHECKOUT = """<html><body><h1>checkout</h1>
<form method="post" action="https://pay.example.test/charge">
  <input name="card_number"><input type="password" name="card_pin">
  <button type="submit">pay</button>
</form></body></html>"""

#: The order page: a dynamic document that a static suffix must not be able to reach.
ORDERS = """<html><body><h1>orders</h1>
<p>order 2026-114 - 128.00 - shipped</p>
<p>order 2026-113 - 42.00 - pending</p>
<p>account: 4411-8832</p></body></html>"""

UPLOAD = """<html><body><h1>upload</h1>
<form method="post" action="/upload" enctype="multipart/form-data">
  <input type="file" name="avatar" accept=".php,.exe,image/*">
  <button type="submit">send</button>
</form></body></html>"""



#: files the upload probe stored: name -> content (process-local on purpose)
_UPLOADS: dict[str, str] = {}


#: Coupon state for the redeem row. Module level, like the upload store above.
#: A coupon whose "already used" window is one second. That is short enough that a
#: check arriving later still finds a fresh coupon, and long enough that a burst
#: racing inside the same instant all see the unused state.
#: code -> last acceptance time. Per code, because two different checks submit two
#: different values and must not share the "already used" state.
_COUPON: dict = {}

#: Files an extraction left outside its directory, keyed by the name they escaped
#: to. The unzip handler below fills this; GET serves it, which is the read-back the
#: zip-slip rule needs.
_ESCAPED: dict = {}

#: Not routed yet. LAB-BUSL-007 is planned, and a planned row whose path answers
#: would make tests/test_lab_skeleton.py fail - which is the point of that test.
CART_PAGE = (
    '<html><body><h1>cart</h1>'
    '<form method="post" action="/cart">'
    '<input name="qty" value="1"><button type="submit">add</button>'
    '</form></body></html>'
)

REDEEM_PAGE = (
    '<html><body><h1>redeem a coupon</h1>'
    '<form method="post" action="/redeem">'
    '<input name="code" value="X1"><button type="submit">redeem</button>'
    '</form></body></html>'
)


def handle_post(path: str, form, raw: str = "", headers: dict = None,
                body: bytes = b""):
    """Accept one uploaded file and keep it so the probe can read it back."""
    if path.rstrip("/") == "/cart":
        #: The total is arithmetic on whatever arrived: a negative quantity becomes a
        #: credit, and the response shows it.
        qty = (form.get("qty") or ["1"])[0]
        return 200, "<html><body>cart total: " + qty + " items</body></html>", BASE
    if path.rstrip("/") == "/unzip":
        return _unzip((raw or "").encode("latin-1", "replace"))
    if path.rstrip("/") == "/redeem":
        #: Read, sleep, write: the window LH-RACE-001 looks for. A correct handler
        #: would do the state change atomically and answer "already redeemed" to the
        #: second request.
        import time as _time
        code = (form.get("code") or ["?"])[0]
        now = _time.time()
        #: Keyed by the coupon code: the rule that replays every form uses the page's
        #: own value, so it must not spend the coupon the race check is about.
        if now - _COUPON.get(code, 0.0) < 1.0:
            return 200, "<html><body>already redeemed</body></html>", BASE
        _time.sleep(0.15)                 # the window: read happened, write has not
        _COUPON[code] = _time.time()
        return 200, "<html><body>success: redeemed</body></html>", BASE
    if path.rstrip("/") != "/upload":
        return None
    match = re.search(r'filename="([^"]+)"', raw or "")
    name = match.group(1) if match else "probe.txt"
    marker = re.search(r"lowhunt-upload-[a-z0-9]+", raw or "")
    _UPLOADS[name] = marker.group(0) if marker else (raw or "")
    return 201, "stored " + name, (("Content-Type", "text/plain"),)


def _unzip(raw: bytes) -> tuple[int, str, tuple]:
    """Extract without validating entry names: the defect itself."""
    import io as _io
    import zipfile as _zip
    try:
        bundle = _zip.ZipFile(_io.BytesIO(raw))
    except Exception:
        return 400, "not a zip", (("Content-Type", "text/plain"),)
    for entry in bundle.namelist():
        data = bundle.read(entry)
        if ".." in entry or entry.startswith("/"):
            #: The escape: the name is used as a path, so ../ lands above the target.
            _ESCAPED[entry.rsplit("/", 1)[-1]] = data.decode("utf-8", "replace")
    return 200, "extracted", (("Content-Type", "text/plain"),)


def _stored(path: str):
    name = path.lstrip("/")
    if name in _ESCAPED:
        return 200, _ESCAPED[name], (("Content-Type", "text/plain"),)
    prefix = "/files/"
    if not path.startswith(prefix):
        return None
    name = path[len(prefix):]
    if name not in _UPLOADS:
        return 404, "no such file", (("Content-Type", "text/plain"),)
    return 200, _UPLOADS[name], (("Content-Type", "text/plain"),)


def handle(path: str, query: dict[str, list[str]]):
    #: The home page is the first request of every scan, so it is where the coupon
    #: goes back to unused. Without this the gate run inherits the state of whatever
    #: ran before it in the same process, and the race row turns flaky.
    if path == "/":
        _COUPON.clear()
    stored = _stored(path)
    if stored is not None:
        return stored
    """The cache-deception hole: any static-looking suffix still returns the page.

    The trailing-slash form is served too: a crawler may normalise the link either
    way, and a 404 there would hide the defect the row exists to plant.
    """
    if path.rstrip("/") == "/orders/2026":
        return 200, ORDERS, NO_CACHE + (("Cache-Control", "private, no-store"),)
    if path.startswith("/orders/2026/") and path.split("/")[-1].count(".") == 1:
        return 200, ORDERS, NO_CACHE + (("Cache-Control", "private, no-store"),)
    # The aggressive write probe writes then deletes; this reports what is left, so a
    # test can prove the cleanup instead of trusting the log.
    if path.rstrip("/") == "/probe-state":
        body = ("clean" if not _WRITTEN
                else "dirty: " + ", ".join(sorted(_WRITTEN)))
        return 200, "<html><body>" + body + "</body></html>", BASE
    return None


DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-BUSL-001",
        family="WSTG-BUSL",
        path="/checkout",
        expects=("LH-FRM-002",),
        summary="credential form posts to a host outside the target",
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-002",
        family="WSTG-BUSL",
        path="/orders/2026",
        expects=("LH-CAC-003",),
        #: Demoted on 2026-12-05: the origin really answers the static suffix, but
        #: LH-CAC-003 misses it under a full scan (it fires when driven directly).
        #: A row only the isolated harness can reproduce is not proof.
        summary="static suffix on the order path still returns the dynamic page (flaky in a scan)",
        #: Restored on 2026-12-05 once the real cause was fixed: LH-CAC-003 spent one
        #: of its four probe slots on the homepage before deciding not to probe it.
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-003",
        family="WSTG-BUSL",
        path="/coupon",
        expects=("LH-CAC-006",),
        summary="Cache-Control max-age together with an Expires in the past",
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-005",
        family="WSTG-BUSL",
        path="/",
        expects=("LH-MTD-001",),
        summary="OPTIONS advertises PUT and DELETE on an unauthenticated origin",
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-009",
        family="WSTG-BUSL",
        path="/cart",
        expects=("LH-BUSL-001",),
        summary="a negative quantity is stored and echoed",
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-008",
        family="WSTG-BUSL",
        path="/unzip",
        expects=("LH-ZIP-001",),
        summary="extraction trusts ../ in the entry name and the file is served",
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-007",
        family="WSTG-BUSL",
        path="/redeem-page",
        expects=("LH-RACE-001",),
        summary="one coupon, redeeming five at once, accepted twice",
        milestone="seeded",
    ),
    Defect(
        id="LAB-BUSL-004",
        family="WSTG-BUSL",
        path="/upload",
        expects=("LH-UPL-001",),
        summary="upload input accepts .php and .exe",
        milestone="seeded",
    ),
    #: the write probe stores a file and reads it back; it needs --aggressive,
    #: which is also why gate runs this family with that switch
    Defect(
        id="LAB-BUSL-006",
        family="WSTG-BUSL",
        path="/upload",
        expects=("LH-UPL-002",),
        summary="a posted file is stored and served back anonymously",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
    "/checkout": (200, CHECKOUT, BASE),
    "/orders/2026": (200, ORDERS, NO_CACHE + (("Cache-Control", "private, no-store"),)),
    "/redeem-page": (200, REDEEM_PAGE, BASE),
    "/cart": (200, CART_PAGE, BASE),
    "/coupon": (
        200,
        "<html><body><h1>coupon applied</h1><p>10% off order 2026-114</p></body></html>",
        NO_CACHE
        + (
            ("Cache-Control", "public, max-age=600"),
            ("Expires", "Thu, 01 Jan 1970 00:00:00 GMT"),
        ),
    ),
    "/upload": (200, UPLOAD, BASE),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES", "handle"]
