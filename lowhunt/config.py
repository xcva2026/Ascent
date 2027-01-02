"""Scan configuration: one dataclass, YAML-loadable, CLI-overridable.

Precedence (lowest to highest): dataclass defaults -> YAML file -> CLI flags.
The ordering lives in :func:`lowhunt.cli.commands._apply_overrides`, which is
the single answer to "where did this value come from". This module owns only the
defaults and the `merged()` step that applies an override mapping.
"""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field, fields, replace
from typing import Any, Mapping

from lowhunt.models import Confidence, Severity
from lowhunt.proof import Proof

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 lowhunt/1.0"
)


@dataclass(slots=True)
class ScanConfig:
    # -- targets ----------------------------------------------------------- #
    targets: list[str] = field(default_factory=list)

    # -- politeness / transport ------------------------------------------- #
    #: which transport runs: "py" (httpx in-process) or "go" (sidecar binary).
    #: The Go path is opt-in so a missing binary can never surprise a scan.
    transport: str = "py"
    concurrency: int = 10
    rate: float = 15.0                 # requests per second, global
    burst: int = 10                    # token bucket burst
    timeout: float = 15.0
    connect_timeout: float = 8.0
    retries: int = 2
    retry_backoff: float = 0.6
    max_redirects: int = 5
    max_body_bytes: int = 2_000_000
    #: hard safety budget per target. A full scan probes the whole catalogue, so
    #: this has to exceed the number of checks or the last rows (and the target
    #: lane behind them) silently get nothing - 4492 rows need room for 4492.
    max_requests: int = 6000
    #: wall-clock budget in seconds (0 = none). Expiry stops new work, it does
    #: not cancel in-flight requests - killing a task mid-request loses the
    #: evidence it was about to record.
    deadline: float = 0.0
    #: skip checks that already completed for this host (see lowhunt.scanstate)
    resume: bool = False
    state_dir: str = "reports/.state"
    #: record progress whether or not this run resumes anything. Set by the CLI
    #: whenever --resume or --state-dir is given, so an interrupted scan leaves
    #: something for the next run to skip. Default False: a plain scan writes no
    #: state file, because a scanner that litters reports/.state unasked is rude.
    state_enabled: bool = False
    #: render pages in a real browser before extracting links and forms. Off by
    #: default: 1-2 s per page, and only single-page apps benefit.
    render: bool = False
    #: how many pages per target may be rendered before falling back to raw HTML
    render_max: int = 20
    #: browser binary; empty means "find Edge or Chrome"
    render_browser: str = ""
    render_timeout: float = 25.0
    #: how many headless browsers may run at once, process-wide (each one spawns
    #: ~17 helper processes; six at once measured 105)
    render_concurrency: int = 2
    #: write a HAR 1.2 file of every exchange to this path (empty = off)
    har_path: str = ""
    #: mirror every finding to this JSONL file as it is produced (empty = off)
    findings_path: str = ""
    #: in-process response cache ceiling, in bytes (default 128 MiB)
    cache_bytes: int = 128 * 1024 * 1024
    #: On-disk response cache (D5). Empty means memory only. A ttl of 0 caches
    #: nothing across runs on purpose: reusing yesterday's page today is a wrong answer.
    cache_db: str = ""
    cache_ttl: float = 0.0
    #: Findings store to consult for earlier human decisions (D7). Empty = no memory.
    feedback_db: str = ""
    #: One consistent browser identity per target, chosen from the host (U2).
    rotate_identity: bool = False
    #: What counts as "too loud". Configurable because a rate that is polite to one
    #: site is noise to another; the defaults are the ones the console warns with.
    noise_requests_per_page: float = 30.0
    noise_requests_per_second: float = 20.0
    #: Speak HTTP/2 when the h2 package is present (T1). Off by default: HTTP/2 moves
    #: the Host header into :authority, and the header checks read Host directly.
    http2: bool = False
    #: Probe TCP ports before crawling, and crawl every web port found (T6).
    port_scan: bool = False
    port_list: str = ""
    port_timeout: float = 1.5
    #: consecutive clean responses needed before lifting a rate penalty
    recover_after: int = 40
    user_agent: str = DEFAULT_UA
    proxy: str | None = None
    #: Several proxies (file or comma list). Rotated per target, never per request:
    #: a changing exit address breaks cookies and CSRF tokens mid-session.
    proxy_pool: str = ""
    proxy_cooldown: float = 300.0
    verify_tls: bool = False
    extra_headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    #: optional login replay: {login_url, username, password, user_field, ...}
    #: repr=False so a logged config never prints the password
    auth: dict[str, Any] = field(default_factory=dict, repr=False)

    # -- crawling ---------------------------------------------------------- #
    max_pages: int = 80
    max_depth: int = 3
    respect_robots: bool = True
    crawl_subdomains: bool = True
    include_static: bool = False
    #: how many sitemap URLs to take. 0 disables sitemap reading entirely.
    sitemap_urls: int = 200
    #: only take sitemap entries modified within this many days (0 = all of them).
    #: Undated entries are always kept: a missing lastmod is not evidence of an
    #: old page, and dropping it would make an incremental scan quietly narrower.
    sitemap_since_days: int = 0
    #: drop catalogue rows whose product the detected stack does not name. Off
    #: means every imported row is probed, which is 8k requests of mostly 404.
    catalogue_gate: bool = True
    #: directory probes from the shipped wordlist. 0 means none: brute force is an
    #: operator decision, not a default.
    dir_brute: int = 0
    exclude_patterns: list[str] = field(default_factory=list)
    extra_hosts: list[str] = field(default_factory=list)

    # -- checks ------------------------------------------------------------ #
    enable: list[str] = field(default_factory=list)     # empty = all default
    disable: list[str] = field(default_factory=list)
    min_severity: str = "info"
    #: lowest confidence to keep: tentative | firm | confirmed
    min_confidence: str = "tentative"
    #: weakest proof tier to keep: fingerprint | differential | confirmed
    min_proof: str = "fingerprint"
    tags: list[str] = field(default_factory=list)
    #: enables state-changing verbs (PUT/DELETE) in the method probe
    aggressive: bool = False
    #: intrusiveness ceiling: passive | safe | intrusive | dangerous.
    #: Default dangerous keeps existing CLI behaviour; lower it for production
    #: or let the MCP server cap it for AI agents.
    safety_level: str = "dangerous"
    #: concurrency follows observed backpressure. On by default in the shrink-only
    #: direction: a target that starts answering 429/503 must be given less
    #: parallelism, and that can only make a scan quieter. Growth beyond the
    #: configured concurrency stays opt-in (--autoscale), because raising your own
    #: parallelism against someone else's server is a decision, not a default.
    autoscale: bool = True
    #: allow the pool to grow past the configured concurrency when the target is
    #: calm. --autoscale asks for this; the default only ever shrinks.
    autoscale_growth: bool = False
    #: pick payloads from the detected stack instead of sending the whole table.
    #: Off by default: it changes what a scan sends, so it is opt-in until the lab
    #: says it is at least as good.
    ai_payloads: bool = False
    #: let a local model order the target checks from what the crawl found. Off by
    #: default: it changes when a finding arrives, not whether it does.
    ai_plan: bool = False
    #: time-based blind injection: off by default, because every probe waits out a
    #: sleep and a false positive cannot be reproduced by hand
    timing: bool = False
    #: quick | standard | full - how many of the imported checks run
    profile: str = "full"
    #: keep request/response excerpts in the payload and reports
    include_evidence: bool = True
    #: report formats to write; the default five are the ones a person opens first
    formats: list[str] = field(
        default_factory=lambda: ["console", "json", "sarif", "markdown", "html"]
    )
    #: exit non-zero when a finding at or above this severity exists
    fail_on: str | None = None
    log_level: str = "info"
    #: how many parameters the reflector/download probes may touch per URL
    max_params_per_url: int = 12
    #: extra per-target request budget granted to active checks
    active_budget: int = 250

    # -- output ------------------------------------------------------------ #
    output_dir: str = "reports"
    quiet: bool = False

    # ------------------------------------------------------------------ #

    def __post_init__(self) -> None:
        self.concurrency = max(1, int(self.concurrency))
        self.rate = max(0.0, float(self.rate))
        self.timeout = max(1.0, float(self.timeout))
        self.max_pages = max(1, int(self.max_pages))
        self.max_depth = max(0, int(self.max_depth))
        self.max_requests = max(10, int(self.max_requests))
        self.cache_bytes = max(1024 * 1024, int(self.cache_bytes))
        self.recover_after = max(5, int(self.recover_after))
        self.retries = max(0, int(self.retries))
        self.min_severity = Severity.parse(self.min_severity).name.lower()
        self.min_confidence = str(self.min_confidence).strip().lower()
        self.min_proof = str(self.min_proof).strip().lower()
        self.formats = [f.lower() for f in self.formats]
        self.extra_headers = {
            str(k): str(v) for k, v in (self.extra_headers or {}).items() if k
        }

    # -- derived ----------------------------------------------------------- #

    @property
    def min_severity_enum(self) -> Severity:
        return Severity.parse(self.min_severity)

    @property
    def min_confidence_enum(self) -> Confidence:
        return Confidence[self.min_confidence.upper()]

    @property
    def min_proof_enum(self) -> Proof:
        return Proof(self.min_proof)

    @property
    def base_headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "close",
        }
        headers.update(self.extra_headers)
        return headers

    def for_target(self, target_url: str) -> "ScanConfig":
        cfg = replace(self)
        cfg.targets = [target_url]
        return cfg

    # -- serialisation ----------------------------------------------------- #

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> "ScanConfig":
        """Accept both flat and sectioned (``scan:`` / ``checks:`` / ``output:``) YAML."""
        flat: dict[str, Any] = {}
        known = {f.name for f in fields(cls)}
        aliases = {
            "url": "targets", "urls": "targets", "target": "targets",
            "ua": "user_agent", "threads": "concurrency", "jobs": "concurrency",
            "delay": "rate", "out": "output_dir", "format": "formats",
            "severity": "min_severity", "exclude": "exclude_patterns",
            "headers": "extra_headers", "robots": "respect_robots",
        }
        for section in ("scan", "crawl", "checks", "output", "targets_section"):
            sub = data.get(section)
            if isinstance(sub, Mapping):
                flat.update(sub)
        for key, value in data.items():
            if key in ("scan", "crawl", "checks", "output"):
                continue
            flat.setdefault(key, value)

        normalised: dict[str, Any] = {}
        for key, value in flat.items():
            name = aliases.get(key, key)
            if name in known:
                normalised[name] = value

        if "targets" in normalised and isinstance(normalised["targets"], str):
            normalised["targets"] = [normalised["targets"]]
        if isinstance(normalised.get("formats"), str):
            normalised["formats"] = [f.strip() for f in normalised["formats"].split(",") if f.strip()]
        if isinstance(normalised.get("tags"), str):
            normalised["tags"] = [t.strip() for t in normalised["tags"].split(",") if t.strip()]
        return cls(**normalised)

    @classmethod
    def from_yaml(cls, path: str) -> "ScanConfig":
        try:
            import yaml
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("PyYAML is required to load config files") from exc
        raw = open(path, "rb").read()
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            # PowerShell 5.1 `lowhunt init-config > cfg.yaml` writes UTF-16 with a
            # BOM. Accepting it is cheaper than telling every Windows user to
            # retype the command with Out-File -Encoding utf8.
            try:
                text = raw.decode("utf-16")
            except UnicodeDecodeError as exc:
                raise ValueError(
                    f"config file {path} has a UTF-16 BOM but is not valid UTF-16"
                ) from exc
        else:
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                # A bare UnicodeDecodeError tells the reader nothing about why.
                raise ValueError(
                    f"config file {path} is not UTF-8 (Notepad 'ANSI' and cmd.exe > "
                    f"use the local code page; save the file as UTF-8)"
                ) from exc
        data = yaml.safe_load(text) or {}
        if not isinstance(data, Mapping):
            raise ValueError(f"config root must be a mapping, got {type(data).__name__}")
        return cls.from_mapping(data)

    def merged(self, overrides: Mapping[str, Any]) -> "ScanConfig":
        clean = {k: v for k, v in overrides.items() if v is not None}
        return replace(self, **clean)

    # -- validation -------------------------------------------------------- #

    def validate(self) -> list[str]:
        problems: list[str] = []
        if not self.targets:
            problems.append("no targets given (use -u URL, -f FILE, or targets: in YAML)")
        if self.rate == 0 and self.concurrency > 4:
            problems.append("rate=0 (unlimited) with high concurrency is impolite; cap one of them")
        if self.max_pages > 5000:
            problems.append("max_pages > 5000 will take a long time")
        if self.noise_requests_per_page <= 0:
            problems.append("noise_requests_per_page must be above zero; a threshold of "
                            "zero calls every scan noisy")
        if self.noise_requests_per_second <= 0:
            problems.append("noise_requests_per_second must be above zero")
        for fmt in self.formats:
            if fmt not in SUPPORTED_FORMATS:
                problems.append(f"unknown output format: {fmt!r}")
        if self.min_confidence.upper() not in Confidence.__members__:
            problems.append(
                f"unknown min_confidence: {self.min_confidence!r} "
                "(choose from tentative, firm, confirmed)"
            )
        try:
            Proof(self.min_proof)
        except ValueError:
            problems.append(
                f"unknown min_proof: {self.min_proof!r} "
                "(choose from fingerprint, differential, confirmed)"
            )
        from lowhunt.safety import SafetyLevel

        try:
            SafetyLevel.parse(self.safety_level)
        except ValueError as exc:
            problems.append(str(exc))
        problems.extend(auth_problems(self.auth))
        return problems


def auth_problems(raw: object) -> list[str]:
    """What the login replay would reject - answered before any request is sent.

    The replay itself raises LoginError with the same wording, but only once the
    scan is already running: by then the crawl has happened and the operator is
    reading a stack trace instead of a sentence. One list, two callers.
    """
    if not raw:
        return []
    if not isinstance(raw, Mapping):
        return ["auth must be a mapping of login_url/username/password"]
    problems: list[str] = []
    identities = raw.get("identities")
    if identities:
        # Two-identity scans (IDOR) carry cookies, not a login form: demanding a
        # login_url there rejected a configuration the engine supports.
        if not isinstance(identities, list) or len(identities) < 2:
            return ["auth.identities needs at least two entries"]
        for index, entry in enumerate(identities):
            if not isinstance(entry, Mapping) or not (entry.get("cookie") or entry.get("headers")):
                problems.append(
                    "auth.identities[%d] needs a cookie or headers" % index)
        return problems
    mode = str(raw.get("mode") or "form").strip().lower()
    if mode not in ("form", "json", "cookie", "bearer", "basic"):
        return ["auth.mode must be one of form, json, cookie, bearer, basic, "
                "got %r" % (raw.get("mode"),)]
    if mode == "cookie":
        return ([] if str(raw.get("cookie") or "").strip()
                else ["auth.mode cookie needs auth.cookie"])
    if mode == "bearer":
        return ([] if str(raw.get("token") or "").strip()
                else ["auth.mode bearer needs auth.token"])
    if mode == "basic":
        problems = []
        if raw.get("username") in (None, ""):
            problems.append("auth.username is required")
        if raw.get("password") is None and not os.environ.get("LOWHUNT_PASSWORD"):
            problems.append("auth.password is unset for basic auth")
        return problems
    login_url = str(raw.get("login_url") or "").strip()
    if not login_url:
        problems.append("auth.login_url is required")
    elif not login_url.startswith(("http://", "https://", "/")):
        problems.append("auth.login_url must be http(s) or a path")
    if str(raw.get("method") or "post").upper() not in ("GET", "POST"):
        problems.append(
            "auth.method must be GET or POST, got %r" % (raw.get("method"),)
        )
    if raw.get("username") in (None, ""):
        problems.append("auth.username is required")
    if raw.get("password") is None and not os.environ.get("LOWHUNT_PASSWORD"):
        problems.append(
            "auth.password is unset; put it in the YAML, use --password-stdin, "
            "or export LOWHUNT_PASSWORD"
        )
    for path in raw.get("protected_paths") or []:
        if not str(path).startswith("/"):
            problems.append("auth.protected_paths entries must start with /: %r" % (path,))
    return problems


#: kept in sync with lowhunt.report.available(); a format the reporter can render
#: must not be rejected by config validation (that is how "vscode" was unusable)
SUPPORTED_FORMATS = ("console", "json", "sarif", "markdown", "html", "csv", "junit",
                     "vscode", "evidence-diff")


def load_targets_file(path: str) -> list[str]:
    out: list[str] = []
    # utf-8-sig: PowerShell's `Set-Content -Encoding utf8` writes a BOM, and a BOM
    # on the first line turned the first target into "unsupported scheme" - the
    # last line of the batch reported an error the operator could not see.
    with open(path, "r", encoding="utf-8-sig") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if "#" in line:
                line = line.split("#", 1)[0].strip()
            if line:
                out.append(line)
    return out


def default_config_path() -> str | None:
    for candidate in ("lowhunt.yaml", "lowhunt.yml", ".lowhunt.yaml"):
        if os.path.isfile(candidate):
            return candidate
    home = os.path.expanduser("~")
    for candidate in (os.path.join(home, ".config", "lowhunt", "config.yaml"),):
        if os.path.isfile(candidate):
            return candidate
    return None


__all__ = ["DEFAULT_UA", "SUPPORTED_FORMATS", "ScanConfig", "default_config_path", "load_targets_file"]
