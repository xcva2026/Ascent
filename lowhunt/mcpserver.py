"""Serve the scanner to AI agents over the Model Context Protocol.

    lowhunt mcp --allow-target '*.staging.example.com'
    lowhunt mcp --max-profile standard

The server speaks MCP over stdio, the transport `claude mcp add lowhunt --
lowhunt mcp` wires into Claude Code and friends. Three tools:

    list_checks(query)            -> id, name, severity, tags of every check
    explain_check(check_id)       -> the `lowhunt explain` view, as a dict
    scan_target(url, ...)         -> run one scan, return summary + report paths

Two hard rails, set once at server start and not per call:

  --allow-target (repeatable)   host glob patterns or CIDR networks an agent
                                may scan. Without it only loopback is allowed.
  --max-profile                 the highest profile an agent may request
                                (default: standard; full needs an explicit pass)

Anything outside the rails is refused with the reason, not silently dropped.
The rails exist because "scan whatever the model decides" is how a helpful
assistant becomes an unintentional scanner of somebody else's production site.

The rails live in plain functions so the test suite can exercise them without
the `mcp` package installed; `serve()` is the only place that imports it.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from lowhunt.config import ScanConfig
from lowhunt.registry import discover, select
from lowhunt.safety import SafetyLevel
from lowhunt.utils import slugify

#: Hosts that cannot belong to anybody else: scanning them cannot annoy a
#: stranger, so an agent without an explicit allow-list is pointed at these.
LOOPBACK_NAMES = frozenset({"localhost"})
LOOPBACK_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

PROFILE_RANK = {"quick": 0, "standard": 1, "full": 2}

#: A non-loopback target gets at most this rate, same as the CLI's polite default.
POLITE_RATE = 5.0

INSTALL_HINT = ("missing dependency 'mcp': run "
                "pip install 'ascent-b3[mcp]' (or 'pip install mcp')")


# --------------------------------------------------------------------------- #
# rails
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Rails:
    """What an agent may ask for, parsed once at server start."""

    networks: tuple[ipaddress.ip_network, ...]
    globs: tuple[str, ...]
    max_profile: str
    max_pages: int
    max_safety: SafetyLevel
    output_dir: str

    def host_allowed(self, host: str) -> bool:
        host = (host or "").lower().rstrip(".")
        if not host:
            return False
        if host in LOOPBACK_NAMES or host.endswith(".localhost"):
            return True
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None
        if address is not None:
            return any(address in net for net in LOOPBACK_NETWORKS) or any(
                address in net for net in self.networks
            )
        if self._loopback_only():
            return False
        return any(fnmatchcase(host, glob) for glob in self.globs)

    def _loopback_only(self) -> bool:
        return not self.globs and not self.networks

    def profile_allowed(self, profile: str) -> bool:
        return PROFILE_RANK.get(profile, 99) <= PROFILE_RANK[self.max_profile]

    def cap_pages(self, requested: int) -> int:
        return max(1, min(int(requested), self.max_pages))


def parse_rails(
    allow_targets: list[str] | None = None,
    max_profile: str = "standard",
    max_pages_cap: int = 25,
    output_dir: str = "reports",
    max_safety_level: str = "safe",
) -> Rails:
    """Turn CLI strings into a Rails; a bad entry is a usage error, not a warning."""
    if max_profile not in PROFILE_RANK:
        raise ValueError(
            "unknown --max-profile %r (choose from %s)"
            % (max_profile, ", ".join(PROFILE_RANK))
        )
    try:
        max_safety = SafetyLevel.parse(max_safety_level)
    except ValueError as exc:
        raise ValueError(f"bad --max-safety-level: {exc}") from exc
    networks: list[ipaddress.ip_network] = []
    globs: list[str] = []
    for raw in allow_targets or []:
        entry = (raw or "").strip().lower()
        if not entry:
            continue
        if "/" in entry:
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError as exc:
                raise ValueError(f"bad --allow-target network {raw!r}: {exc}") from exc
        else:
            globs.append(entry)
    if max_pages_cap < 1:
        raise ValueError("--max-pages-cap must be at least 1")
    return Rails(
        networks=tuple(networks),
        globs=tuple(globs),
        max_profile=max_profile,
        max_pages=int(max_pages_cap),
        max_safety=max_safety,
        output_dir=output_dir,
    )


def polite_config(config: ScanConfig, rails: Rails) -> ScanConfig:
    """Lower the rate when the target is not ours - the CLI's rule, inherited."""
    hosts = {(urlsplit(target).hostname or "").lower() for target in config.targets}
    hosts.discard("")
    if hosts and all(_is_loopback(host) for host in hosts):
        return config
    if config.rate > POLITE_RATE:
        return config.merged({"rate": POLITE_RATE})
    return config


def _is_loopback(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if host in LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in net for net in LOOPBACK_NETWORKS)


# --------------------------------------------------------------------------- #
# server
# --------------------------------------------------------------------------- #


def serve(
    allow_targets: list[str] | None = None,
    max_profile: str = "standard",
    max_pages_cap: int = 25,
    output_dir: str = "reports",
    max_safety_level: str = "safe",
) -> int:
    """Build the FastMCP app with the rails baked in, then serve stdio."""
    try:
        rails = parse_rails(
            allow_targets, max_profile, max_pages_cap, output_dir, max_safety_level
        )
    except ValueError as exc:
        print(f"error: {exc}")
        return 2

    try:
        from mcp.server.fastmcp import FastMCP
    except ModuleNotFoundError as exc:
        if exc.name == "mcp":
            print(INSTALL_HINT)
            return 2
        raise

    mcp = FastMCP(
        "lowhunt",
        instructions=(
            "Web exposure scanner. Authorised targets only. scan_target runs one "
            "scan and returns a finding summary plus the report path; start with "
            "profile 'quick', explain_check() tells you what a check does before "
            "you spend its requests."
        ),
    )

    @mcp.tool()
    def list_checks(query: str = "") -> list[dict]:
        """List registered checks (id, name, severity, tags). `query` filters by id."""
        needle = (query or "").lower()
        return [
            {
                "id": meta.id,
                "name": meta.name,
                "severity": meta.severity.label,
                "tags": list(meta.tags),
            }
            for meta in discover()
            if needle in meta.id.lower() or needle in meta.name.lower()
        ][:50]

    @mcp.tool()
    def explain_check(check_id: str) -> dict:
        """Explain one check: what it sends, what it concludes, how to fix it."""
        for meta in discover():
            if meta.id == check_id:
                return {
                    "id": meta.id,
                    "name": meta.name,
                    "severity": meta.severity.label,
                    "tags": list(meta.tags),
                    "cwe": list(meta.cwe),
                    "owasp": list(meta.owasp),
                    "summary": meta.summary,
                    "remediation": meta.remediation,
                    "cost_requests": meta.cost,
                }
        return {"error": f"unknown check id: {check_id}"}

    @mcp.tool()
    async def scan_target(
        url: str,
        profile: str = "quick",
        max_pages: int = 15,
        checks: list[str] | None = None,
        compliance: bool = False,
        cbom: bool = False,
    ) -> dict:
        """Scan one http(s) target and return a finding summary + report paths."""
        from lowhunt.engine import ScanEngine
        from lowhunt.report import write_all

        parts = urlsplit(url.strip())
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return {"error": "scan_target needs an http(s) URL with a host"}
        if not rails.host_allowed(parts.hostname):
            return {
                "error": (
                    "target not allowed by this server's --allow-target rails "
                    "(default: loopback only); ask the operator to add it"
                ),
                "host": parts.hostname,
            }
        if profile not in PROFILE_RANK:
            return {"error": f"unknown profile {profile!r}"}
        if not rails.profile_allowed(profile):
            return {
                "error": (
                    f"profile {profile!r} exceeds this server's --max-profile "
                    f"{rails.max_profile!r}"
                ),
                "max_profile": rails.max_profile,
            }

        config = polite_config(
            ScanConfig.merged(
                ScanConfig(),
                {
                    "targets": [url.strip()],
                    "profile": profile,
                    "max_pages": rails.cap_pages(max_pages),
                    "formats": ["json"],
                    "output_dir": rails.output_dir,
                    "safety_level": rails.max_safety.label,
                },
            ),
            rails,
        )
        try:
            selected = select(config, check_ids=checks or None)
        except KeyError as exc:
            return {"error": f"unknown check id: {exc}"}
        if not selected:
            return {"error": "no checks selected for this profile"}

        engine = ScanEngine(config.for_target(url.strip()), checks=selected)
        try:
            result = await engine.scan(url.strip())
        except Exception as exc:  # noqa: BLE001 - the agent sees the message, not a crash
            return {"error": f"{type(exc).__name__}: {exc}", "target": url}

        from lowhunt.utils import ensure_dir

        ensure_dir(rails.output_dir)
        port = getattr(result.target, "port", None)
        host = slugify(result.target.host)
        if port and port not in (80, 443):
            host = f"{host}_{port}"
        stem = f"mcp-{host}-{time.strftime('%Y%m%d-%H%M%S')}"
        try:
            written = write_all(
                result, ["json"], rails.output_dir, stem,
                include_evidence=config.include_evidence,
            )
        except Exception as exc:  # noqa: BLE001
            return {"error": f"could not write report: {exc}", "target": url}

        counts: dict[str, int] = {}
        for finding in result.findings:
            label = finding.severity.label
            counts[label] = counts.get(label, 0) + 1
        top = [
            {
                "check_id": f.check_id,
                "title": f.title,
                "severity": f.severity.label,
                "url": f.url,
            }
            for f in sorted(
                result.findings,
                key=lambda f: -getattr(f.severity, "rank", 0),
            )[:10]
        ]
        payload = {
            "target": result.target.url,
            "profile": profile,
            "findings_total": len(result.findings),
            "findings_by_severity": counts,
            "top_findings": top,
            "reports": written,
            "note": "full evidence lives in the JSON report",
        }
        if compliance:
            from lowhunt.compliance import compliance_summary

            payload["compliance"] = compliance_summary(
                result.findings, checks_run=[c.id for c in selected]
            )
        if cbom and parts.scheme == "https":
            from lowhunt import cbom as cbom_mod

            try:
                document = await cbom_mod.collect_async(url.strip())
                payload["cbom"] = {
                    "components": len(document.get("components", [])),
                    "posture": document.get("posture", {}),
                }
            except Exception as exc:  # noqa: BLE001
                payload["cbom"] = {"error": f"{type(exc).__name__}: {exc}"}
        return payload

    mcp.run(transport="stdio")
    return 0
