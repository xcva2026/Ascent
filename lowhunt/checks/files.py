"""Well-known sensitive paths.

Two things make this check usable rather than noisy:

**Content confirmation.** A 200 alone means nothing - countless sites answer
200 with a styled "not found" page. Every probe therefore declares byte-level
markers that must appear in the body, so `/.git/config` only fires when
`[core]` is really there.

**Soft-404 baselining.** Before probing, three random paths are fetched. If they
both return the same status and near-identical length, the site is generating a
catch-all page, and every probe whose response resembles that baseline is
discarded even when its markers happen to match loosely. Without this step the
scan produces a wall of false positives on any SPA router.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target
from lowhunt.snapshot import Snapshot
from lowhunt.utils import sha1

# --------------------------------------------------------------------------- #
# Soft-404 fingerprinting helpers
# --------------------------------------------------------------------------- #

_DIGITS = re.compile(r"\d+")
_HEXISH = re.compile(r"\b[0-9a-f]{8,}\b", re.I)
_WHITESPACE = re.compile(r"\s+")


def normalise_page(text: str, limit: int = 4000) -> str:
    """Flatten a page so that per-request volatility does not defeat comparison.

    Random tokens, timestamps and ids are exactly what makes a naive soft-404
    baseline fail on real sites, so they are collapsed before comparing.
    """
    text = text[:20_000]
    text = _HEXISH.sub("{hex}", text)
    text = _DIGITS.sub("{n}", text)
    text = _WHITESPACE.sub(" ", text)
    return text.strip()[:limit]


@dataclass(frozen=True, slots=True)
class FileProbe:
    path: str
    name: str
    severity: Severity
    markers: tuple[bytes, ...]
    #: if any of these appear, the response is a generic page, not the file
    negative: tuple[bytes, ...] = (b"<!DOCTYPE html", b"<html")
    note: str = ""
    #: every exposure needs a fix; the generic one covers the build-artefact family
    remediation: str = (
        "Deny dotfiles, archives and build artefacts at the web server and keep "
        "configuration outside the document root."
    )


PROBES: tuple[FileProbe, ...] = (
    # ---- version control ------------------------------------------------- #
    # .git/* lives in LH-GIT-001: it needs both HEAD and config to escalate, and
    # reporting the same URL from two checks at two severities is noise.
    FileProbe(
        path="/.svn/entries",
        name="Subversion metadata",
        severity=Severity.MEDIUM,
        markers=(b"dir\n", b"svn://", b"<?xml"),
        remediation="Block `/.svn/` and `/.hg/` at the web server.",
    ),
    FileProbe(
        path="/.hg/requires",
        name="Mercurial metadata",
        severity=Severity.MEDIUM,
        markers=(b"revlog", b"store"),
        remediation="Block `/.hg/` at the web server.",
    ),
    # ---- environment / config -------------------------------------------- #
    FileProbe(
        path="/.env",
        name="Environment file",
        severity=Severity.MEDIUM,
        markers=(b"APP_KEY=", b"DB_PASSWORD=", b"SECRET_KEY=", b"AWS_SECRET", b"DB_HOST="),
        remediation=(
            "Move `.env` outside the document root, deny dotfiles by default "
            "(`location ~ /\\.` in nginx), and rotate every secret it contained."
        ),
        negative=(),
    ),
    FileProbe(
        path="/.env.local",
        name="Local environment file",
        severity=Severity.MEDIUM,
        markers=(b"APP_", b"DB_", b"SECRET", b"KEY="),
        remediation="Deny dotfiles by default and rotate exposed secrets.",
        negative=(),
    ),
    FileProbe(
        path="/config.json",
        name="Configuration JSON",
        severity=Severity.LOW,
        markers=(b"\"password\"", b"\"secret\"", b"\"apiKey\"", b"\"database\"", b"\"host\""),
        remediation="Serve configuration from outside the document root.",
        negative=(),
    ),
    FileProbe(
        path="/web.config",
        name="IIS web.config",
        severity=Severity.MEDIUM,
        markers=(b"<configuration", b"<system.webServer>"),
        remediation=(
            "IIS blocks this by default via the `fileExtension` handler; if it is "
            "readable, the handler mapping is misconfigured."
        ),
        negative=(),
    ),
    FileProbe(
        path="/.htaccess",
        name="Apache .htaccess",
        severity=Severity.LOW,
        markers=(b"RewriteEngine", b"<IfModule", b"Options"),
        remediation="Deny dotfiles in the server configuration.",
        negative=(),
    ),
    FileProbe(
        path="/.htpasswd",
        name="Apache password file",
        severity=Severity.MEDIUM,
        markers=(b":$apr1$", b":$2y$", b":{SHA}"),
        remediation="Store password files outside the document root.",
        negative=(),
    ),
    # ---- backups / dumps -------------------------------------------------- #
    FileProbe(
        path="/backup.zip",
        name="Backup archive",
        severity=Severity.MEDIUM,
        markers=(b"PK\x03\x04",),
        remediation="Never leave archives in the document root; move backups to object storage.",
        negative=(),
    ),
    FileProbe(
        path="/www.zip",
        name="Site archive",
        severity=Severity.MEDIUM,
        markers=(b"PK\x03\x04",),
        remediation="Never leave archives in the document root.",
        negative=(),
    ),
    FileProbe(
        path="/db.sql",
        name="SQL dump",
        severity=Severity.MEDIUM,
        markers=(b"CREATE TABLE", b"INSERT INTO", b"DROP TABLE"),
        remediation="Never leave database dumps in the document root.",
        negative=(),
    ),
    FileProbe(
        path="/dump.sql",
        name="SQL dump",
        severity=Severity.MEDIUM,
        markers=(b"CREATE TABLE", b"INSERT INTO", b"DROP TABLE"),
        remediation="Never leave database dumps in the document root.",
        negative=(),
    ),
    # ---- framework / build artefacts ------------------------------------- #
    FileProbe(
        path="/package.json",
        name="Node package manifest",
        severity=Severity.LOW,
        markers=(b"\"dependencies\"", b"\"devDependencies\"", b"\"name\":"),
        remediation=(
            "Serve only the built bundle; the manifest discloses exact dependency "
            "versions, which map straight onto known CVEs."
        ),
        negative=(),
    ),
    FileProbe(
        path="/composer.json",
        name="PHP composer manifest",
        severity=Severity.LOW,
        markers=(b"\"require\"", b"\"autoload\""),
        remediation="Serve only the built application, not build manifests.",
        negative=(),
    ),
    FileProbe(
        path="/Dockerfile",
        name="Container build file",
        severity=Severity.LOW,
        markers=(b"FROM ", b"RUN "),
        remediation="Exclude build files from the deployed tree.",
        negative=(),
    ),
    FileProbe(
        path="/.dockerignore",
        name="Docker ignore file",
        severity=Severity.INFO,
        markers=(b"node_modules", b".git", b".env"),
        remediation="Exclude build files from the deployed tree.",
        negative=(),
    ),
    # ---- application diagnostics ----------------------------------------- #
    FileProbe(
        path="/server-status",
        name="Apache server-status",
        severity=Severity.LOW,
        markers=(b"Apache Server Status", b"Server Version:", b"Total Accesses"),
        remediation="Restrict `/server-status` to `127.0.0.1` via `Require local`.",
        negative=(),
    ),
    FileProbe(
        path="/phpinfo.php",
        name="phpinfo() output",
        severity=Severity.MEDIUM,
        markers=(b"PHP Version", b"phpinfo()", b"Configuration File (php.ini)"),
        remediation="Remove phpinfo scripts from production.",
        negative=(),
    ),
    FileProbe(
        path="/actuator/env",
        name="Spring Boot actuator environment",
        severity=Severity.MEDIUM,
        markers=(b"\"propertySources\"", b"\"activeProfiles\""),
        remediation=(
            "Do not expose actuator endpoints publicly; if you must, restrict them "
            "to an admin port with authentication, and set "
            "`management.endpoints.web.exposure.include=health`."
        ),
        negative=(),
    ),
    FileProbe(
        path="/actuator/health",
        name="Spring Boot actuator health",
        severity=Severity.INFO,
        markers=(b"\"status\":\"UP\"", b"\"health\""),
        remediation="Restrict actuator endpoints to an admin listener.",
        negative=(),
    ),
    FileProbe(
        path="/metrics",
        name="Prometheus metrics endpoint",
        severity=Severity.LOW,
        markers=(b"# HELP ", b"# TYPE "),
        remediation="Restrict metrics scrapers to the internal network.",
        negative=(),
    ),
    FileProbe(
        path="/debug/vars",
        name="Go expvar endpoint",
        severity=Severity.LOW,
        markers=(b"\"cmdline\"", b"\"memstats\""),
        remediation="Do not register expvar on the public mux.",
        negative=(),
    ),
    FileProbe(
        path="/.well-known/security.txt",
        name="security.txt",
        severity=Severity.INFO,
        markers=(b"Contact:", b"Policy:"),
        remediation=(
            "Not a vulnerability - reported as presence information so the report "
            "records that a disclosure channel exists."
        ),
        negative=(),
        note="Presence only.",
    ),
    # ---- editor / OS leftovers ------------------------------------------- #
    FileProbe(
        path="/.DS_Store",
        name="macOS .DS_Store",
        severity=Severity.INFO,
        markers=(b"Bud1", b"\x00\x00\x00\x01Bud1"),
        remediation="Deny dotfiles; exclude `.DS_Store` when packaging.",
        negative=(b"<!DOCTYPE", b"<html"),
    ),
    FileProbe(
        path="/.idea/workspace.xml",
        name="JetBrains workspace file",
        severity=Severity.LOW,
        markers=(b"<project version=", b"<component name="),
        remediation="Exclude IDE directories from the deployed tree.",
        negative=(),
    ),
    FileProbe(
        path="/.vscode/settings.json",
        name="VS Code settings",
        severity=Severity.INFO,
        markers=(b"\"editor.", b"\"files."),
        remediation="Exclude IDE directories from the deployed tree.",
        negative=(),
    ),
    FileProbe(
        path="/.bash_history",
        name="Shell history",
        severity=Severity.MEDIUM,
        markers=(b"sudo ", b"ssh ", b"mysql "),
        remediation="Never deploy a home directory; deny dotfiles at the edge.",
        negative=(),
    ),
    # ---- cloud and editor artefacts -------------------------------------- #
    FileProbe(
        path="/.aws/credentials",
        name="AWS credential file",
        severity=Severity.HIGH,
        markers=(b"aws_access_key_id", b"aws_secret_access_key"),
        remediation=(
            "Never ship the shared credentials file; use instance roles, and rotate "
            "any key that was exposed."
        ),
        negative=(),
    ),
    FileProbe(
        path="/sftp-config.json",
        name="Sublime SFTP configuration",
        severity=Severity.HIGH,
        markers=(b'"host"', b'"password"'),
        remediation=(
            "Deny editor configuration files at the edge; they routinely carry "
            "plaintext deployment credentials."
        ),
        negative=(),
    ),
    FileProbe(
        path="/config/database.yml",
        name="Rails database configuration",
        severity=Severity.HIGH,
        markers=(b"adapter:", b"password:"),
        remediation="Keep configuration outside the document root and rotate the password.",
        negative=(),
    ),
    FileProbe(
        path="/application.properties",
        name="Spring configuration",
        severity=Severity.MEDIUM,
        markers=(b"spring.datasource", b"password="),
        remediation="Serve configuration from outside the web root; externalise secrets.",
        negative=(),
    ),
    FileProbe(
        path="/.ssh/id_rsa",
        name="SSH private key",
        severity=Severity.HIGH,
        markers=(b"BEGIN RSA PRIVATE KEY", b"BEGIN OPENSSH PRIVATE KEY",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.ssh/id_ed25519",
        name="SSH ed25519 private key",
        severity=Severity.HIGH,
        markers=(b"BEGIN OPENSSH PRIVATE KEY", b"PRIVATE KEY",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.kube/config",
        name="Kubernetes client config",
        severity=Severity.HIGH,
        markers=(b"apiVersion:", b"clusters:",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.terraform/terraform.tfstate",
        name="Terraform state",
        severity=Severity.HIGH,
        markers=(b"terraform_version", b"resources",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/service-account.json",
        name="Google service account key",
        severity=Severity.HIGH,
        markers=(b"private_key", b"client_email",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/client_secrets.json",
        name="Google OAuth client secret",
        severity=Severity.MEDIUM,
        markers=(b"client_secret", b"installed",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.npmrc",
        name="npm registry token",
        severity=Severity.MEDIUM,
        markers=(b"_authToken",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.pypirc",
        name="PyPI credentials",
        severity=Severity.MEDIUM,
        markers=(b"[pypi]", b"password",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.netrc",
        name="netrc credentials",
        severity=Severity.HIGH,
        markers=(b"machine ", b"password ",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.pgpass",
        name="PostgreSQL password file",
        severity=Severity.HIGH,
        markers=(b":5432:", b":postgres:",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.env.production",
        name="Production environment file",
        severity=Severity.MEDIUM,
        markers=(b"APP_KEY=", b"DB_",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.env.dev",
        name="Development environment file",
        severity=Severity.MEDIUM,
        markers=(b"APP_ENV=", b"DB_",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.env.staging",
        name="Staging environment file",
        severity=Severity.MEDIUM,
        markers=(b"APP_ENV=", b"DB_",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.env.backup",
        name="Environment file backup",
        severity=Severity.MEDIUM,
        markers=(b"DB_PASSWORD=", b"SECRET",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.env.bak",
        name="Environment file backup",
        severity=Severity.MEDIUM,
        markers=(b"DB_PASSWORD=", b"SECRET",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/config.php.bak",
        name="PHP config backup",
        severity=Severity.MEDIUM,
        markers=(b"<?php", b"DB_",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/wp-config.php.bak",
        name="WordPress config backup",
        severity=Severity.HIGH,
        markers=(b"DB_PASSWORD", b"<?php",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/appsettings.json",
        name="ASP.NET configuration",
        severity=Severity.MEDIUM,
        markers=(b"ConnectionStrings", b"Logging",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/appsettings.Development.json",
        name="ASP.NET dev configuration",
        severity=Severity.MEDIUM,
        markers=(b"ConnectionStrings", b"DetailedErrors",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/application.yml",
        name="Spring Boot configuration",
        severity=Severity.MEDIUM,
        markers=(b"spring:", b"datasource",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/config/secrets.yml",
        name="Rails secrets",
        severity=Severity.HIGH,
        markers=(b"secret_key_base", b"production:",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/settings.py",
        name="Django settings",
        severity=Severity.HIGH,
        markers=(b"SECRET_KEY", b"DATABASES",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/local_settings.py",
        name="Django local settings",
        severity=Severity.HIGH,
        markers=(b"SECRET_KEY", b"DEBUG",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.gitlab-ci.yml",
        name="GitLab CI configuration",
        severity=Severity.LOW,
        markers=(b"stages:", b"script:",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.github/workflows/deploy.yml",
        name="GitHub Actions workflow",
        severity=Severity.LOW,
        markers=(b"runs-on:", b"uses:",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.travis.yml",
        name="Travis CI configuration",
        severity=Severity.LOW,
        markers=(b"language:", b"script:",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/backup.tar",
        name="Site archive",
        severity=Severity.MEDIUM,
        markers=(b"ustar",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/dump.rdb",
        name="Redis dump file",
        severity=Severity.HIGH,
        markers=(b"REDIS",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/db.sqlite3",
        name="SQLite database file",
        severity=Severity.HIGH,
        markers=(b"SQLite format 3",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/data.sql",
        name="SQL export",
        severity=Severity.MEDIUM,
        markers=(b"INSERT INTO", b"CREATE TABLE",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/site.zip",
        name="Site archive",
        severity=Severity.MEDIUM,
        markers=(b"PK\x03\x04",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/actuator/heapdump",
        name="Spring heap dump",
        severity=Severity.HIGH,
        markers=(b"JAVA PROFILE",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/actuator/configprops",
        name="Spring configuration properties",
        severity=Severity.HIGH,
        markers=(b"contexts", b"beans",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/console",
        name="Application server console",
        severity=Severity.MEDIUM,
        markers=(b"console", b"login",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
    FileProbe(
        path="/.htaccess.bak",
        name="Apache config backup",
        severity=Severity.LOW,
        markers=(b"RewriteEngine", b"<IfModule",),
        remediation="Deny this path at the edge and rotate anything it contained.",
        negative=(),
    ),
)


@dataclass(slots=True)
class Baseline:
    """Fingerprint of the site's generic catch-all page."""

    active: bool = False
    status: int = 0
    length: int = 0
    digest: str = ""
    norm: str = ""
    hint: str = ""

    def resembles(self, status: int, length: int, digest: str, text: str = "") -> bool:
        """Is this response the site's catch-all page?

        Order matters. An exact body match is conclusive; a normalised match is
        conclusive; and only when neither is available do we fall back to a
        length heuristic. Falling back too eagerly is how a real `.env` whose
        size happens to sit near the 404 page gets silently discarded.
        """
        if not self.active:
            return False
        if status != self.status:
            return False
        if self.digest and digest and digest == self.digest:
            return True
        if self.norm and text:
            return normalise_page(text) == self.norm
        if self.length == 0:
            return False
        return abs(length - self.length) <= max(32, int(self.length * 0.02))


#: Paths that a dedicated, stronger rule also grades. Keeping both findings is
#: deliberate - two lenses cross-check each other - but the pair has to say so, or
#: a reader sees "two problems" where there is one (roadmap: duplicate reporting).
ALSO_GRADED_BY = {
    "/server-status": "LH-INF-010",
    "/server-info": "LH-INF-010",
}


@register
class SensitiveFilesCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-FIL-001",
        name="Sensitive file exposed",
        severity=Severity.MEDIUM,
        summary=(
            "A path that should never be reachable is being served. Depending on the "
            "file this discloses the full source history, database credentials, a "
            "database dump, or a framework's internal configuration - each of which "
            "is a direct stepping stone rather than a hygiene issue."
        ),
        remediation=(
            "Deny dotfiles and archive extensions at the edge, keep build artefacts "
            "and configuration outside the document root, and rotate any secret that "
            "was reachable."
        ),
        cwe=("CWE-538", "CWE-552"),
        owasp=("A05:2021", "A01:2021"),
        tags=("files", "misconfig", "disclosure"),
        cost=66,
    )

    #: parallel probe width - the transport's rate limiter is the real governor
    PROBE_CONCURRENCY = 4
    #: samples taken to decide whether the site has a catch-all page
    BASELINE_SAMPLES = 3

    #: never probe these on a live target even if aggressive is set
    def _probes(self, ctx: CheckContext) -> tuple[FileProbe, ...]:
        return PROBES

    async def _deny_baseline(self, ctx: CheckContext) -> tuple[int, ...]:
        """Status of two dot-paths that cannot exist.

        Apache sites routinely deny every dotfile with one rule, which answers
        403 for /.htaccess and for /.nothing-here alike. Without this control a
        401/403 was read as "the file exists" and every such site collected three
        free findings - exactly what happened on the first real scan.
        """
        cached = ctx.scratch_get("files.deny")
        if cached is not None:
            return cached
        codes: list[int] = []
        for token in (ctx.fresh_token("chk"), ctx.fresh_token("chk")):
            snap = await ctx.get(ctx.url("/." + token), cache=False)
            codes.append(0 if snap is None or snap.error else snap.status)
        ctx.scratch_set("files.deny", tuple(codes))
        return tuple(codes)

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        baseline = await self.get_baseline(ctx)
        await self._deny_baseline(ctx)
        sem = asyncio.Semaphore(self.PROBE_CONCURRENCY)

        async def probe_one(probe: FileProbe) -> list[Finding]:
            async with sem:
                if ctx.budget_left <= 2:
                    return []
                try:
                    return await self._probe_once(ctx, probe, baseline)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    return []

        groups = await asyncio.gather(*(probe_one(p) for p in self._probes(ctx)))
        return [finding for group in groups for finding in group]

    async def _probe_once(
        self, ctx: CheckContext, probe: FileProbe, baseline: Baseline
    ) -> list[Finding]:
        snap = await ctx.get(
            ctx.url(probe.path),
            cache=False,
            headers={"Accept": "*/*"},
        )
        if snap is None or snap.error:
            return []
        body = snap.body
        if snap.status not in (200, 206, 401, 403):
            return []

        # 401/403 says the file exists but is protected - worth a quiet note,
        # unless a path that cannot exist is answered the same way.
        if snap.status in (401, 403):
            deny = ctx.scratch_get("files.deny") or ()
            if probe.path.startswith("/.") and deny and all(
                code in (401, 403) for code in deny
            ):
                return []
            if baseline.resembles(snap.status, len(body), sha1(body), snap.text(8000)):
                return []
            return [self.finding(
                url=ctx.url(probe.path),
                summary=f"`{probe.path}` exists but is access-controlled ({snap.status}).",
                severity=Severity.INFO,
                confidence=Confidence.TENTATIVE,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=snap.render_response(300),
                    note=probe.note or "Presence inferred from the status code.",
                ),
                slot=f"file-protected:{probe.path}",
                title=f"{probe.name} present (protected)",
            )]

        if baseline.resembles(snap.status, len(body), sha1(body), snap.text(8000)):
            return []
        if len(body) == 0:
            return []

        matched = [marker for marker in probe.markers if marker in body]
        if not matched:
            return []
        if probe.negative and any(neg in body for neg in probe.negative):
            return []

        partner = ALSO_GRADED_BY.get(probe.path)
        note = (" Also graded by " + partner + " (stronger evidence); this row is the "
                "same exposure seen by the file probe, not a second issue.") if partner else ""
        return [self.finding(
            url=ctx.url(probe.path),
            summary=(
                f"`{probe.path}` is served with expected content "
                f"({probe.name.lower()})." + note
            ),
            proof="confirmed",
            also_graded_by=partner or "",
            severity=probe.severity,
            confidence=Confidence.CONFIRMED,
            remediation=probe.remediation,
            evidence=Evidence(
                request=snap.request.render(),
                response=snap.render_response(600),
                matched=tuple(m.decode("latin-1", "replace") for m in matched),
                note=probe.note,
            ),
            slot=f"file:{probe.path}",
            title=f"{probe.name} exposed at {probe.path}",
        )]

    # -- baseline ---------------------------------------------------------- #

    async def get_baseline(self, ctx: CheckContext) -> Baseline:
        """Compute the catch-all fingerprint once per target, then reuse it."""
        cached = ctx.scratch_get("soft404.baseline")
        if isinstance(cached, Baseline):
            return cached
        baseline = await self.compute_baseline(ctx)
        ctx.scratch_set("soft404.baseline", baseline)
        return baseline

    async def compute_baseline(self, ctx: CheckContext) -> Baseline:
        """Sample N random paths; if they agree, the site has a catch-all page.

        Three samples instead of two because a single coincidence (one path
        hitting a real route) would otherwise poison the baseline for the whole
        scan. Divergent samples mean "cannot baseline", which is a safe answer:
        the content markers still carry the detection on their own.
        """
        tokens = [ctx.fresh_token("nf") for _ in range(self.BASELINE_SAMPLES)]
        snaps = await asyncio.gather(*(
            ctx.get(ctx.url(f"/{token}.html"), cache=False) for token in tokens
        ))
        # isinstance keeps the narrowing explicit: gather's declared type is broad
        # enough that both this reader and a static checker need the guard.
        usable = [s for s in snaps if isinstance(s, Snapshot) and s.error is None and s.body]
        if len(usable) < 2:
            return Baseline()

        statuses = {s.status for s in usable}
        if len(statuses) != 1:
            return Baseline()
        status = statuses.pop()
        if status not in (200, 301, 302, 403, 404):
            return Baseline()

        lengths = [len(s.body) for s in usable]
        spread = max(lengths) - min(lengths)
        if spread > max(64, int(min(lengths) * 0.10)):
            return Baseline()          # bodies differ in size: dynamic content

        norms = {normalise_page(s.text()) for s in usable}
        if len(norms) != 1:
            return Baseline()          # differs beyond volatile tokens

        digests = {sha1(s.body) for s in usable}
        return Baseline(
            active=True,
            status=status,
            length=sum(lengths) // len(lengths),
            digest=next(iter(digests)) if len(digests) == 1 else "",
            norm=norms.pop(),
            hint=f"catch-all page: status={status} ~{lengths[0]}B",
        )


@register
class UploadLandsCheck(TargetCheck):
    """A write is only proven when the bytes come back with our marker (A7)."""

    meta = CheckMeta(
        id="LH-UPL-002",
        name="Uploaded file is stored and readable back",
        severity=Severity.MEDIUM,
        summary=("A file posted to the application is stored and served back without a "
                 "session. Whatever else the endpoint accepts, it accepts writes from "
                 "anonymous callers and makes them public."),
        remediation=("Require a session and a content-type allow-list on upload, store the "
                     "bytes outside the web root, and serve them through an authorised "
                     "handler."),
        cwe=("CWE-434", "CWE-306"),
        owasp=("A04:2021", "A01:2021"),
        tags=("upload", "file"),
        aggressive=True,
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject) -> Iterable[Finding]:
        from lowhunt import uploadprobe

        token = ctx.fresh_token("lhu")
        name = uploadprobe.probe_name(token)
        marker = uploadprobe.marker(token)
        boundary = "----lowhunt" + token
        body = (
            "--%s\r\nContent-Disposition: form-data; name=\"file\"; "
            "filename=\"%s\"\r\nContent-Type: text/plain\r\n\r\n%s\r\n--%s--\r\n"
            % (boundary, name, marker, boundary)
        )
        headers = {"Content-Type": "multipart/form-data; boundary=" + boundary}
        for path in ("/upload", "/api/upload"):
            posted = await ctx.request("POST", ctx.url(path), data=body, headers=headers,
                                       cache=False)
            if posted is None or posted.status not in (200, 201, 202, 204):
                continue
            fetched = await ctx.get(ctx.url("/files/" + name), cache=False)
            if fetched is None or fetched.error:
                continue
            deleted = await ctx.request("DELETE", ctx.url("/files/" + name), cache=False)
            cleaned = deleted is not None and deleted.status in (200, 202, 204)
            proven, why = uploadprobe.verdict(fetched.text(20_000), token, cleaned)
            if not proven:
                continue
            return [self.finding(
                url=ctx.url(path),
                summary=why,
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(response=fetched.render_response(200)),
                slot=path,
                probe=name,
                proof="confirmed",
            )]
        return []
