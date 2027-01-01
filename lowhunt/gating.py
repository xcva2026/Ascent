"""Only pay for catalogue rows whose product the target actually runs.

The imported catalogue is 8,183 rows. On a normal site most of them are asking
whether an unrelated product is exposed: probing a Django app for a ColdFusion
console is 404 traffic, and at 92 percent of all requests it is the difference
between a scan that finishes politely and one that looks like an attack.

Gating is deliberately conservative, because a wrong cut is a silent false
negative:

* a row with no product on record is always kept;
* a row whose product appears anywhere in the detected tech is kept;
* when nothing was detected, nothing is cut - an unknown stack means an unknown
  catalogue.
"""

from __future__ import annotations

import re
from typing import Iterable, Sequence

__all__ = ["gate", "gate_with_reason", "product_of", "products"]

_WORD = re.compile(r"[^a-z0-9]+")

#: Rows whose "product" is a vulnerability id rather than a product name. They
#: cannot be matched against a detected stack, and dropping them would silently
#: remove every CVE-named template from a scan.
_ID_LIKE = re.compile(r"^(cnvd|cve|edb|ghsa|ms)[-_ ]?\d", re.I)


def _norm(text: str) -> str:
    return _WORD.sub(" ", str(text).lower()).strip()


def products(rows: Iterable[object]) -> dict[str, str]:
    """check id -> product name, for every catalogue row that names one."""
    out: dict[str, str] = {}
    for row in rows:
        check_id = getattr(row, "id", "") or ""
        product = getattr(row, "product", "") or ""
        if check_id and product:
            out[check_id] = str(product)
    return out


def _catalogue_map() -> dict[str, str]:
    try:
        from lowhunt.exposure_catalog import CONSOLES
    except Exception:  # pragma: no cover - catalogue is generated, may be absent
        return {}
    return products(CONSOLES)


def product_of(check_id: str) -> str:
    """The product a catalogue row names, or an empty string."""
    return _catalogue_map().get(check_id, "")




#: CVE ids are matched against the CPE index instead of against the stack name:
#: a template called CVE-2021-44228 does not say "Java", the index does.
_CVE_ID = re.compile(r"^cve[-_ ]?\d{4}[-_ ]?\d{3,}$", re.I)

_CVE_PRODUCTS: dict[str, set[str]] | None = None


def cve_products() -> dict[str, set[str]]:
    """CVE -> the products its CPE data names, built once from the KB."""
    global _CVE_PRODUCTS
    if _CVE_PRODUCTS is not None:
        return _CVE_PRODUCTS
    index: dict[str, set[str]] = {}
    try:
        from lowhunt import kb

        cpe = kb.load("cpe-index", default={}) or {}
    except Exception:  # pragma: no cover - a missing KB means "no opinion"
        cpe = {}
    for product_key, rows in cpe.items():
        if not isinstance(rows, list):
            continue
        # vendor:product - both halves are worth matching, because nuclei names
        # a template after whichever half the vendor published.
        names = {part for part in str(product_key).lower().split(":") if part}
        for row in rows:
            if not isinstance(row, dict):
                continue
            cve = str(row.get("cve") or "").upper()
            if not cve:
                continue
            index.setdefault(cve, set()).update(names)
    _CVE_PRODUCTS = index
    return index


def _cve_matches(cve_id: str, tech: set[str]) -> bool:
    """True when the stack matches a product the CVE names; unknown keeps it."""
    products = cve_products().get(cve_id.upper())
    if not products:
        return True
    for name in products:
        if _matches(name, tech):
            return True
    return False


def _matches(product: str, tech: set[str]) -> bool:
    """True when the product is recognisable inside the detected tech names."""
    wanted = _norm(product)
    if _CVE_ID.match(str(product).strip()):
        return _cve_matches(str(product).strip(), tech)
    if not wanted or _ID_LIKE.match(str(product).strip()):
        return True
    tokens = [token for token in wanted.split() if len(token) > 2]
    for name in tech:
        have = _norm(name)
        if not have:
            continue
        if wanted in have or have in wanted:
            return True
        if tokens and all(token in have for token in tokens):
            return True
    return False


def gate(checks: Sequence[object], tech: Iterable[str],
         product_for=product_of) -> tuple[list[object], int]:
    """Split checks into (kept, dropped). Only catalogue rows are ever dropped."""
    kept, dropped, _ = gate_with_reason(checks, tech, product_for)
    return kept, dropped


def gate_with_reason(checks: Sequence[object], tech: Iterable[str],
                     product_for=product_of) -> tuple[list[object], int, str]:
    """Same split, plus a sentence saying *why* it came out that way.

    A count alone cannot tell "nothing was identified, so nothing was cut" apart from
    "nothing matched, so everything was cut" - and those two mean opposite things
    about whether fingerprinting worked.
    """
    names = {str(t) for t in tech if str(t).strip()}
    if not names:
        return list(checks), 0, "no stack identified; nothing was gated"
    kept: list[object] = []
    dropped = 0
    for check in checks:
        check_id = getattr(getattr(check, "meta", None), "id", "")
        if not str(check_id).startswith("LH-NUC-"):
            kept.append(check)
            continue
        product = product_for(check_id)
        if _matches(product, names):
            kept.append(check)
        else:
            dropped += 1
    total = len(checks)
    if dropped:
        reason = "gated %d of %d row(s) against %d detected product(s)" % (
            dropped, total, len(names))
    else:
        reason = "nothing gated: every catalogue row matched the detected stack"
    return kept, dropped, reason

