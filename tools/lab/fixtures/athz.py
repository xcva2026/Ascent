"""WSTG-ATHZ: authorization.

The one family that needs two people. An IDOR is not a property of a URL, it is a
property of a URL and two identities, so the lab has to hold both sessions and the
runner has to configure both cookies (--identities).

Two rows, not three: the planned AUT-001 row duplicated ATHN-001, and a rule counted
twice inflates the denominator without adding proof.

Each row is a different resource. That matters: the rule reports per URL, so two
resources prove the check reads the list rather than firing once and stopping.

The interesting part is the third, anonymous request the rule makes - if a guest gets
the same bytes it is an unauthenticated page (LH-AUT-001's job), not an IDOR. This lab
answers 401 to a guest precisely so the rule can tell the difference.

Roadmap: served by tools/lab/run.py --identities.
Depends on: lab.defects, fixtures.conf.BASE, lowhunt.identities.
Blocks: the per-family recall number for ATHZ.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures.conf import BASE

DEFAULT_HEADERS = BASE

HOME = """<html><body><h1>records</h1>
<ul><li><a href="/orders/1">order 1</a></li>
<li><a href="/invoices/7">invoice 7</a></li></ul></body></html>"""

#: Same bytes for every signed-in caller: the ownership check never happens.
ORDER = """<html><body><h1>order 1</h1>
<p>customer: alice</p><p>total: 128.00</p><p>card: **** 8832</p>
<p>address: 12 Mill Lane</p></body></html>"""

INVOICE = """<html><body><h1>invoice 7</h1>
<p>customer: alice</p><p>amount: 42.00</p><p>status: paid</p>
<p>reference: INV-2026-007</p></body></html>"""

FORBIDDEN = "<html><body><h1>401</h1><p>sign in required, this page needs a session</p></body></html>"


def handle(path: str, query: dict[str, list[str]], headers: dict[str, str]):
    """Signed-in callers always get the record; a guest is turned away.

    The cookie value is not checked - that is the defect: bob's session reads alice's
    order as if it were his own.
    """
    if path in ("/orders/1", "/orders/2", "/invoices/7"):
        cookie = {k.lower(): v for k, v in headers.items()}.get("cookie", "")
        if "session=" not in cookie:
            return 401, FORBIDDEN, BASE
        return 200, INVOICE if path == "/invoices/7" else ORDER, BASE
    return None


DEFECTS: tuple[Defect, ...] = (
    Defect(
        id="LAB-ATHZ-001",
        family="WSTG-ATHZ",
        path="/orders/1",
        expects=("LH-IDR-001",),
        summary="both identities read the same order, a guest is refused",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHZ-002",
        family="WSTG-ATHZ",
        path="/invoices/7",
        expects=("LH-IDR-001",),
        summary="the same hole on a second listed resource",
        milestone="seeded",
    ),
    Defect(
        id="LAB-ATHZ-003",
        family="WSTG-ATHZ",
        path="/orders/2",
        expects=("LH-IDR-001",),
        summary="a numeric sibling id the operator never listed is just as open",
        milestone="seeded",
    ),
)

ROUTES: dict[str, tuple[int, str, tuple[tuple[str, str], ...]]] = {
    "/": (200, HOME, BASE),
}

__all__ = ["DEFAULT_HEADERS", "DEFECTS", "ROUTES", "handle"]
