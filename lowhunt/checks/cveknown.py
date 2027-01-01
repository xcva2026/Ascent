"""Known CVEs for the stack we actually observed.

Two limits are written into the code, because they are the difference between a
finding and a scare:

* only an exact recorded version is reported. The index has no affected ranges (see
  cvecheck), so "PHP 7.4.3" never inherits a CVE recorded for "*";
* confidence is firm, not confirmed: a version match says the component is the one a
  template talks about, not that the bug is reachable here. Proving reachability is a
  different job, done by the injection checks with payloads.
"""

from __future__ import annotations

from typing import Iterable

from lowhunt import cvecheck
from lowhunt.checks.contract import CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Finding, Observation, Severity

__all__ = ["CveKnown", "findings_for", "pairs_from_names"]


def pairs_from_names(names: Iterable[str]) -> list[tuple[str, str]]:
    """("nginx/1.24.0", "PHP/8.2.1") -> [("nginx", "1.24.0"), ("PHP", "8.2.1")]."""
    pairs: list[tuple[str, str]] = []
    for name in names or ():
        text = str(name or "").strip()
        if not text or "/" not in text:
            continue
        product, _, version = text.partition("/")
        product, version = product.strip(), version.strip()
        if product and version:
            pairs.append((product, version))
    return pairs


def findings_for(pairs: Iterable[tuple[str, str]]) -> list[Finding]:
    """One finding per (product, version) with an exact match. Silent otherwise."""
    out: list[Finding] = []
    for product, version in pairs:
        result = cvecheck.lookup(product, version)
        if not result.exact:
            continue
        top = result.exact[0]
        severity = Severity.HIGH if top.cvss >= 7.0 else Severity.MEDIUM
        listed = ", ".join("%s (recorded %s)" % (entry.cve, entry.range)
                           for entry in result.exact[:6])
        out.append(Finding(
            check_id="LH-CVE-001",
            title="%s %s matches a recorded CVE" % (product, version),
            severity=severity,
            confidence=Confidence.FIRM,
            url="(stack fingerprint)",
            summary=("%s reports version %s, and the knowledge base records %d CVE(s) "
                     "for exactly that version. A version match is not proof of "
                     "exploitability: it says this build is the one the record is about."
                     % (product, version, len(result.exact))),
            remediation=("Confirm the CVE applies to your build, then upgrade to a "
                         "release outside the affected versions. Remove version banners "
                         "so the next scan has to guess."),
            detail="matched by exact version; no exploitation attempted",
            cwe=("CWE-1104",),
            owasp=("A06:2021",),
            tags=("cve", "stale-component"),
            evidence={
                "matched": listed,
                "note": ("exact version match; %d further CVE(s) recorded for this "
                         "product cannot be tied to a version" % result.unversioned),
            },
            meta={"product": product, "version": version,
                  "cvss": top.cvss, "epss": top.epss, "verified": top.verified,
                  "cves": [entry.cve for entry in result.exact]},
        ))
    return out


@register
class CveKnown(TargetCheck):
    """Runs once per target, purely off the fingerprint the crawl already produced."""

    meta = CheckMeta(
        id="LH-CVE-001",
        name="Component version matches a recorded CVE",
        severity=Severity.HIGH,
        summary=("A component reports a version for which the knowledge base records a "
                 "CVE. This is a version match, not a proven exploit."),
        remediation=("Upgrade the component and remove version banners."),
        cwe=("CWE-1104",),
        owasp=("A06:2021",),
        tags=("cve", "stale-component"),
        cost=0,
    )

    async def run(self, ctx, subject: Observation) -> Iterable[Finding]:
        names = ctx.scratch_get("tech.names", ()) or ()
        return findings_for(pairs_from_names(names))
