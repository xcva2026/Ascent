"""One module per WSTG family. Each exports DEFECTS: tuple[Defect, ...].

A family graduates when its handler exists and the runner can serve it; the milestone
field on each Defect says which side of that line it is on. FAMILIES is the single
list both the runner and the tests iterate, so a new module cannot be half-wired.

Roadmap: docs/wstg/COVERAGE.md tracks the per-family counts.
Depends on: lab.defects.
Blocks: the runnable lab.
"""

from __future__ import annotations

from lab.defects import Defect
from lab.fixtures import athn, athz, busl, clnt, conf, cryp, errh, exp, gql, info, inpv, sess

#: family code -> its module
FAMILIES = {
    "CONF": conf,
    "ATHN": athn,
    "ATHZ": athz,
    "SESS": sess,
    "INPV": inpv,
    "ERRH": errh,
    "CRYP": cryp,
    "BUSL": busl,
    "CLNT": clnt,
    "INFO": info,
    #: GraphQL lives under WSTG-APIT; the module keeps its own name so the tests
    #: can keep asserting "family prefix == key".
    "APIT": gql,
    #: not a WSTG chapter: the project's own console catalogue, generated from it
    "EXP": exp,
}


def all_defects() -> tuple[Defect, ...]:
    """Every declared defect, in family order."""
    out: list[Defect] = []
    for module in FAMILIES.values():
        out.extend(module.DEFECTS)
    return tuple(out)


__all__ = ["FAMILIES", "all_defects"]
