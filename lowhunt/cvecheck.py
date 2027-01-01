"""Known CVEs for a component and a version - and the honest limits of that sentence.

The knowledge base records, per vendor:product, the CVEs nuclei knows about with the
version string each template names. What it does **not** record is an affected range:
in the current data 2,108 of 2,7xx rows say "*" and the rest say a single version. So
this module refuses to invent ranges and only reports two things:

* an exact version match ("you run 1.18.0; a CVE is recorded for 1.18.0");
* the count of CVEs recorded for the product with no usable version ("known issues
  exist, none of them can be tied to your build").

Reporting "*" as "you are affected" would flag every instance of every product, which
is the same as reporting nothing while looking like a discovery.
"""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable

__all__ = ["Entry", "Lookup", "load", "lookup", "normalise_version"]

DATA = pathlib.Path(__file__).resolve().parent / "kb" / "data" / "cpe-index.json"


@dataclass(frozen=True)
class Entry:
    cve: str
    product: str
    range: str
    cvss: float
    epss: float
    verified: bool

    def as_dict(self) -> dict:
        return {"cve": self.cve, "product": self.product, "range": self.range,
                "cvss": self.cvss, "epss": self.epss, "verified": self.verified}


@dataclass
class Lookup:
    product: str
    version: str
    exact: list[Entry]
    unversioned: int
    matched_keys: list[str]

    @property
    def confirmed(self) -> bool:
        return bool(self.exact)

    def as_dict(self) -> dict:
        return {"product": self.product, "version": self.version,
                "exact": [entry.as_dict() for entry in self.exact],
                "unversioned_cves": self.unversioned,
                "matched_keys": self.matched_keys}


@lru_cache(maxsize=1)
def load() -> dict[str, list[dict]]:
    """The index, loaded once. Empty dict when the knowledge base is absent."""
    try:
        raw = json.loads(DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def normalise_version(text: str) -> str:
    """Lowercase, strip a leading v, and drop trailing zero components."""
    value = (text or "").strip().lower()
    if value.startswith("v"):
        value = value[1:]
    parts = value.split(".")
    while len(parts) > 1 and parts[-1] in ("0", ""):
        parts.pop()
    return ".".join(parts)


def _keys_for(product: str, index: dict[str, list[dict]]) -> list[str]:
    """vendor:product keys whose product part matches, e.g. "nginx" -> f5:nginx."""
    wanted = normalise_version(product).replace(" ", "")
    if not wanted:
        return []
    hits = [key for key in index if key.split(":", 1)[-1] == wanted]
    if hits:
        return hits
    # Fall back to a loose match so "apache httpd" finds "apache:http_server".
    folded = wanted.replace("_", " ").replace("-", " ")
    return [key for key in index
            if folded in key.split(":", 1)[-1].replace("_", " ").replace("-", " ")]


def lookup(product: str, version: str, index: dict[str, list[dict]] | None = None) -> Lookup:
    """CVEs recorded for exactly this version, plus how many cannot be pinned."""
    table = index if index is not None else load()
    wanted = normalise_version(version)
    keys = _keys_for(product, table)
    exact: list[Entry] = []
    unversioned = 0
    for key in keys:
        for row in table.get(key) or []:
            recorded = str(row.get("range") or "").strip()
            if recorded in ("*", "", "-", "_nil_"):
                unversioned += 1
                continue
            if wanted and normalise_version(recorded) == wanted:
                exact.append(Entry(
                    cve=str(row.get("cve") or ""), product=key, range=recorded,
                    cvss=float(row.get("cvss") or 0.0),
                    epss=float(row.get("epss") or 0.0),
                    verified=bool(row.get("verified"))))
    exact.sort(key=lambda entry: (-entry.epss, -entry.cvss, entry.cve))
    return Lookup(product=product, version=version, exact=exact,
                  unversioned=unversioned, matched_keys=keys)


def explain(result: Lookup) -> str:
    """One line a human can paste into a report without adding claims."""
    if result.exact:
        riskiest = result.exact[0]
        return ("%s %s matches %d recorded CVE(s); riskiest %s (cvss %.1f, epss %.2f)"
                % (result.product, result.version, len(result.exact), riskiest.cve,
                   riskiest.cvss, riskiest.epss))
    if result.unversioned:
        return ("%s has %d recorded CVE(s) with no usable version; none can be tied to %s"
                % (result.product, result.unversioned, result.version or "this build"))
    return "%s %s: nothing recorded" % (result.product, result.version)
