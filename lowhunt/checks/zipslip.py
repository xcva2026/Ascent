"""Zip slip: an archive entry that escapes the extraction directory.

The proof is a file the scanner can read back from a place the archive was never
supposed to write: an entry named ../lhzip<token>.txt, extracted by a handler that
trusts the name, lands in the parent directory and is then served as a normal path.

Scope note: the archive is sent as a raw body with Content-Type application/zip. A
handler that parses only multipart uploads will ignore it, and this check stays
silent rather than guessing.
"""

from __future__ import annotations

import io
import zipfile
from typing import Iterable
from urllib.parse import urljoin

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

#: Endpoints worth trying. Three POSTs are cheap, and upload routes are rarely
#: linked, so a short fixed list beats waiting for a crawl to find one.
CANDIDATES = ("/unzip", "/upload", "/import")


def archive(token: str) -> bytes:
    """A zip with one benign entry and one that climbs out of the directory."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("readme.txt", "hello")
        bundle.writestr("../" + token + ".txt", token)
    return buffer.getvalue()


@register
class ZipSlipCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-ZIP-001",
        name="Zip slip: archive entry escapes the extraction directory",
        severity=Severity.HIGH,
        summary=(
            "An uploaded archive contains an entry named ../something, and that file "
            "comes back from a path outside the extraction directory. Extraction that "
            "trusts the entry name writes wherever the archive says, which is arbitrary "
            "file write on the server."
        ),
        remediation=(
            "Resolve each entry against the target directory and reject anything that "
            "escapes it (canonicalise, then check the prefix). Never pass the entry name "
            "straight into a filesystem call, and extract as an unprivileged user."
        ),
        cwe=("CWE-22", "CWE-409"),
        owasp=("A05:2021",),
        tags=("zip", "upload", "server-side"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if ctx.budget_left < len(CANDIDATES) + 2:
            return []
        token = "lhzip" + ctx.fresh_token("z")
        # The transport speaks text bodies; latin-1 round-trips every byte value, so
        # the archive survives the trip without base64 and without a bytes path.
        body = archive(token).decode("latin-1")
        findings: list[Finding] = []
        for path in CANDIDATES:
            url = urljoin(subject.root + "/", path.lstrip("/"))
            posted = await ctx.request("POST", url, data=body, cache=False,
                                       headers={"Content-Type": "application/zip"})
            if posted is None or posted.error or posted.status not in (200, 201):
                continue
            probe = urljoin(subject.root + "/", token + ".txt")
            back = await ctx.get(probe, cache=False)
            if back is None or back.error or back.status != 200:
                continue
            if token not in back.text(4000):
                continue
            escaped = "../" + token + ".txt"
            summary = ("An archive entry named " + escaped + " survived extraction and "
                       "is served at " + probe + ". The extractor trusted the entry "
                       "name, so an archive can write any path the process can reach.")
            findings.append(self.finding(
                url=url,
                summary=summary,
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=posted.request.render(),
                    response=back.render_response(400),
                    matched=(token,),
                    note="entry written outside the extraction directory, then read back",
                ),
                slot="zipslip:" + path,
                title="Zip slip at " + path,
                escape_url=probe,
            ))
            break
        return findings

