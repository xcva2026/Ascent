"""Immutable-ish domain model shared by every layer.

Design rules
------------
* ``Finding`` is the only thing that crosses layer boundaries outward.
* Every finding carries ``Evidence`` (request/response excerpt) so a report can
  be triaged without re-running the scan.
* ``Target`` normalises one user-supplied URL into the canonical coordinates
  (scheme / host / port / root / base) every other module reads.
* Deduplication is structural: ``Finding.fingerprint`` is derived from the
  check id + normalised location + a per-check discriminator, never from the
  human-readable title (titles get reworded, fingerprints must not drift).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import TYPE_CHECKING, Any, Mapping
from urllib.parse import urlsplit, urlunsplit

from lowhunt.redact import redact

if TYPE_CHECKING:                      # pragma: no cover - typing only
    from lowhunt.headers import Headers
    from lowhunt.snapshot import Snapshot

# --------------------------------------------------------------------------- #
# Severity / confidence
# --------------------------------------------------------------------------- #


class Severity(IntEnum):
    """Ordered so ``max()``/sorting works, and so ``"low"`` compares cheaply."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.capitalize()

    @classmethod
    def parse(cls, value: "str | int | Severity") -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        key = str(value).strip().upper()
        aliases = {"INFORMATIONAL": "INFO", "WARNING": "LOW", "MODERATE": "MEDIUM"}
        key = aliases.get(key, key)
        if key in cls.__members__:
            return cls[key]
        raise ValueError(f"unknown severity: {value!r}")

    def at_least(self, other: "Severity") -> bool:
        return self.value >= other.value


class Confidence(IntEnum):
    """How sure the check is. Drives triage, not severity."""

    TENTATIVE = 0   # heuristic / may be a false positive
    FIRM = 1        # strong signal, needs one human look
    CONFIRMED = 2   # proven by direct differential evidence

    @property
    def label(self) -> str:
        return self.name.capitalize()


# --------------------------------------------------------------------------- #
# Evidence
# --------------------------------------------------------------------------- #

_MAX_EXCERPT = 1600


def _clip(text: str, limit: int = _MAX_EXCERPT) -> str:
    if len(text) <= limit:
        return text
    head = limit // 2
    tail = limit - head - 40
    return f"{text[:head]}\n... [{len(text) - head - tail} bytes elided] ...\n{text[-tail:]}"


@dataclass(slots=True)
class Evidence:
    """Everything a human needs to reproduce the observation."""

    request: str = ""
    response: str = ""
    note: str = ""
    matched: tuple[str, ...] = ()

    def render(self) -> str:
        parts: list[str] = []
        if self.request:
            parts.append("## Request\n```http\n" + _clip(self.request) + "\n```")
        if self.response:
            parts.append("## Response\n```http\n" + _clip(self.response) + "\n```")
        if self.matched:
            parts.append("## Matched\n" + "\n".join(f"- `{m}`" for m in self.matched[:20]))
        if self.note:
            parts.append("## Note\n" + self.note)
        return redact("\n\n".join(parts))

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.request:
            out["request"] = redact(_clip(self.request))
        if self.response:
            out["response"] = redact(_clip(self.response))
        if self.matched:
            out["matched"] = [redact(m) for m in self.matched]
        if self.note:
            out["note"] = redact(self.note)
        return out


# --------------------------------------------------------------------------- #
# Finding
# --------------------------------------------------------------------------- #

_QUERY_VALUE_RE = re.compile(r"=([^&#]*)")
_UUIDISH = re.compile(r"[0-9a-fA-F]{8,}")


def _shape_url(url: str) -> str:
    """Collapse volatile URL parts so repeated hits on one endpoint dedupe.

    ``?id=1`` and ``?id=2`` are the same finding location; the *value* belongs
    in evidence, not in the identity of the bug.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    query = parts.query
    if query:
        names = [p.split("=", 1)[0] for p in query.split("&") if p]
        query = "&".join(f"{n}=" for n in names)
    path = _UUIDISH.sub("{id}", parts.path)
    # A host and its root slash are the same endpoint: ``http://h`` and
    # ``http://h/`` used to shape into two groups, so one finding was reported
    # twice. Empty path -> "/", and a trailing slash is not a different resource
    # either (``/api`` and ``/api/`` dedupe together).
    if not path:
        path = "/"
    elif len(path) > 1:
        path = path.rstrip("/") or "/"
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, query, ""))


@dataclass(slots=True)
class Finding:
    check_id: str
    title: str
    severity: Severity
    url: str
    summary: str
    remediation: str = ""
    detail: str = ""
    confidence: Confidence = Confidence.FIRM
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    evidence: Evidence = field(default_factory=Evidence)
    meta: Mapping[str, Any] = field(default_factory=dict)
    #: set when a finding is rebuilt from a saved report, so its id survives the
    #: round trip even though the slot that produced it was stripped on write
    stable_id: str = ""

    # -- identity ---------------------------------------------------------- #

    @property
    def discriminator(self) -> str:
        """Sub-location key set by checks that emit several findings per URL."""
        return str(self.meta.get("slot", ""))

    @property
    def fingerprint(self) -> str:
        if self.stable_id:
            return self.stable_id
        material = "|".join(
            (self.check_id, _shape_url(self.url), self.discriminator)
        )
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:16]

    # -- serialisation ----------------------------------------------------- #

    def as_dict(self, *, include_evidence: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.fingerprint,
            "check": self.check_id,
            "title": self.title,
            "severity": self.severity.name.lower(),
            "confidence": self.confidence.name.lower(),
            "url": self.url,
            "summary": self.summary,
            "remediation": self.remediation,
            "tags": list(self.tags),
            "cwe": list(self.cwe),
            "owasp": list(self.owasp),
        }
        if self.detail:
            out["detail"] = self.detail
        if include_evidence:
            ev = self.evidence.as_dict()
            if ev:
                out["evidence"] = ev
        if self.meta:
            out["meta"] = {k: v for k, v in self.meta.items() if k != "slot"}
        return out

    def sort_key(self) -> tuple[int, str, str]:
        return (-int(self.severity), self.check_id, self.url)


# --------------------------------------------------------------------------- #
# Target
# --------------------------------------------------------------------------- #

_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass(slots=True, frozen=True)
class Target:
    url: str            # canonical base URL, no trailing slash (except root)
    scheme: str
    host: str           # hostname only (no port)
    port: int
    path: str           # normalised base path, always starts with "/"
    is_ip: bool = False
    #: The target as the operator typed it, when it carried a query string.
    #: url stays canonical (scope and de-duplication key on it); seeds is where
    #: the crawl starts, because a URL like /search?q=x is the only way to reach
    #: that parameter and dropping it silently scanned the wrong page.
    seeds: tuple[str, ...] = ()

    # -- constructors ------------------------------------------------------ #

    @classmethod
    def parse(cls, raw: str, *, default_scheme: str = "https") -> "Target":
        raw = (raw or "").strip()
        if not raw:
            raise ValueError("empty target")
        if "://" not in raw:
            raw = f"{default_scheme}://{raw}"
        parts = urlsplit(raw)
        if parts.scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme: {parts.scheme!r}")
        host = (parts.hostname or "").strip().lower()
        if not host:
            raise ValueError(f"no host in target: {raw!r}")
        port = parts.port or _DEFAULT_PORTS[parts.scheme]
        path = parts.path or "/"
        if not path.startswith("/"):
            path = "/" + path
        if len(path) > 1:
            path = path.rstrip("/") or "/"
        is_ip = bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host)) or ":" in host
        netloc = host if port == _DEFAULT_PORTS[parts.scheme] else f"{host}:{port}"
        query = parts.query
        url = urlunsplit((parts.scheme, netloc, path if path != "/" else "", "", ""))
        seeds: tuple[str, ...] = ()
        if query:
            seeds = (urlunsplit((parts.scheme, netloc, path, query, "")),)
        return cls(
            url=url.rstrip("/") or url,
            scheme=parts.scheme,
            host=host,
            port=port,
            path=path,
            is_ip=is_ip,
            seeds=seeds,
        )

    # -- derived coordinates ----------------------------------------------- #

    @property
    def netloc(self) -> str:
        if self.port == _DEFAULT_PORTS[self.scheme]:
            return self.host
        return f"{self.host}:{self.port}"

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    @property
    def root(self) -> str:
        return self.origin + "/"

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.url


# --------------------------------------------------------------------------- #
# Crawl artefacts
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Field:
    name: str
    type: str = "text"
    value: str = ""
    #: the accept attribute of a file input, verbatim - an absent attribute and
    #: an attribute of "*" mean very different things to an upload check
    accept: str = ""


@dataclass(slots=True)
class Form:
    action: str
    method: str
    fields: tuple[Field, ...] = ()
    has_csrf_token: bool = False

    @property
    def parameter_names(self) -> tuple[str, ...]:
        return tuple(f.name for f in self.fields if f.name)


@dataclass(slots=True)
class Observation:
    """One fetched page plus everything we mined out of it.

    ``snapshot`` is a :class:`~lowhunt.snapshot.Snapshot`. The annotation is a
    string only to keep the import one-directional at runtime; it is a real type
    to any checker, which is what stops ``subject.snapshot`` from being the
    untyped hole it used to be.
    """

    url: str
    snapshot: "Snapshot"
    links: tuple[str, ...] = ()
    forms: tuple[Form, ...] = ()
    scripts: tuple[str, ...] = ()
    comments: tuple[str, ...] = ()
    inline_js: tuple[str, ...] = ()
    #: endpoints the page called while it was rendered (XHR/fetch). Empty unless
    #: --render ran: the raw HTML never names them.
    xhr: tuple[str, ...] = ()
    depth: int = 0

    @property
    def status(self) -> int:
        return self.snapshot.status

    @property
    def text(self) -> str:
        return self.snapshot.text()

    @property
    def headers(self) -> "Headers":
        return self.snapshot.headers


# --------------------------------------------------------------------------- #
# Scan result
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class ScanStats:
    requests: int = 0
    failures: int = 0
    cached: int = 0
    coalesced: int = 0
    retries: int = 0
    pages: int = 0
    checks_run: int = 0
    check_errors: int = 0
    #: how many times the server pushed back (429/503) and we throttled
    backpressure: int = 0
    #: checks that were never started because the wall-clock deadline passed
    skipped_deadline: int = 0
    #: checks skipped because a previous run already completed them (--resume)
    skipped_resume: int = 0
    #: catalogue rows skipped because their product is not part of the stack
    skipped_catalogue: int = 0
    #: why the gate came out that way - "no stack identified" is not the same
    #: fact as "gated 7619 rows", even when both numbers look healthy
    catalogue_gate_reason: str = ""
    #: TCP ports found open by --port-scan, and how many became crawl entrypoints
    ports_open: int = 0
    port_entrypoints: int = 0
    #: findings that carried an earlier human decision (--feedback-db)
    feedback_matched: int = 0
    #: datastores found answering without credentials by --port-scan
    datastores_exposed: int = 0
    elapsed_s: float = 0.0
    #: (seconds since the transport started, cumulative requests) pairs, sampled
    #: about once a second and downsampled in place. Bounded on purpose: a curve
    #: is a drawing, not a recording, and a long scan must not grow a log here.
    rate_samples: list = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "requests": self.requests,
            "failures": self.failures,
            "cached": self.cached,
            "coalesced": self.coalesced,
            "retries": self.retries,
            "pages": self.pages,
            "checks_run": self.checks_run,
            "check_errors": self.check_errors,
            "backpressure": self.backpressure,
            "skipped_deadline": self.skipped_deadline,
            "skipped_resume": self.skipped_resume,
            "skipped_catalogue": self.skipped_catalogue,
            "catalogue_gate_reason": self.catalogue_gate_reason,
            "ports_open": self.ports_open,
            "port_entrypoints": self.port_entrypoints,
            "feedback_matched": self.feedback_matched,
            "datastores_exposed": self.datastores_exposed,
            "elapsed_s": round(self.elapsed_s, 3),
            "rate_samples": list(self.rate_samples),
        }


@dataclass(slots=True)
class ScanResult:
    target: Target
    findings: list[Finding] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    errors: list[str] = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""
    version: str = ""
    #: login replay outcome (cookie *names* only, never values)
    auth: dict[str, Any] = field(default_factory=dict)
    #: per-check cost (runs / requests / seconds / findings), see lowhunt.metrics
    metrics: dict[str, Any] = field(default_factory=dict)
    #: stack inventory detected from response headers/cookies/body markers
    tech: tuple[str, ...] = ()
    #: attack-surface inventory (endpoints, parameters, scripts, forms)
    surface: dict[str, Any] = field(default_factory=dict)
    #: posture grade derived from the finding counts; see lowhunt.posture
    grade: str = ""
    score: float = 0.0

    # -- aggregation ------------------------------------------------------- #

    def counts(self) -> dict[str, int]:
        out = {s.name.lower(): 0 for s in Severity}
        for f in self.findings:
            out[f.severity.name.lower()] += 1
        return out

    def by_severity(self, minimum: Severity = Severity.INFO) -> list[Finding]:
        return [f for f in self.findings if f.severity.value >= minimum.value]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.sort_key())

    def by_check(self) -> dict[str, list[Finding]]:
        """Group by check id, preserving severity order.

        Every reporter used to implement this itself - five copies, with two
        different signatures. It belongs on the result, where the ordering
        guarantee lives.
        """
        grouped: dict[str, list[Finding]] = {}
        for finding in self.sorted_findings():
            grouped.setdefault(finding.check_id, []).append(finding)
        return grouped

    def severity_counts_ordered(self) -> list[tuple["Severity", int]]:
        """``[(CRITICAL, 2), (HIGH, 0), ...]`` - for report headers."""
        counts = self.counts()
        return [
            (level, counts.get(level.name.lower(), 0))
            for level in (
                Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM,
                Severity.LOW, Severity.INFO,
            )
        ]

    def dedupe(self) -> int:
        seen: set[str] = set()
        kept: list[Finding] = []
        for f in self.findings:
            if f.fingerprint in seen:
                continue
            seen.add(f.fingerprint)
            kept.append(f)
        removed = len(self.findings) - len(kept)
        self.findings = kept
        return removed

    @property
    def risk_score(self) -> float:
        """Cheap 0-100 heuristic for sorting targets in a batch."""
        weights = {
            Severity.INFO: 1.0,
            Severity.LOW: 2.5,
            Severity.MEDIUM: 6.0,
            Severity.HIGH: 12.0,
            Severity.CRITICAL: 20.0,
        }
        total = sum(weights[f.severity] for f in self.findings)
        return round(min(100.0, total), 1)

    def fix_first(self, limit: int = 10) -> list[dict[str, Any]]:
        """The ranked "fix first" list - what to open before anything else."""
        from lowhunt.priority import fix_first

        return fix_first(self.findings, limit)

    def verdicts(self) -> dict[str, Any]:
        """Counts per confidence and proof tier - the report's one-glance triage."""
        from lowhunt.proof import summarise

        by_confidence = {level.name.lower(): 0 for level in Confidence}
        for finding in self.findings:
            label = finding.confidence.name.lower()
            by_confidence[label] = by_confidence.get(label, 0) + 1
        proof_summary = summarise(self.findings)
        return {
            "confidence": by_confidence,
            "proof": proof_summary["counts"],
            "weakest_proof": proof_summary["weakest"],
        }

    def to_json(self, *, include_evidence: bool = True) -> str:
        payload = {
            "tool": "lowhunt",
            "version": self.version,
            "target": {
                "url": self.target.url,
                "host": self.target.host,
                "scheme": self.target.scheme,
                "port": self.target.port,
            },
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "stats": self.stats.as_dict(),
            "counts": self.counts(),
            "risk_score": self.risk_score,
            "grade": self.grade,
            "score": self.score,
            "tech": list(self.tech),
            "surface": self.surface,
            "auth": self.auth,
            "metrics": self.metrics,
            "verdicts": self.verdicts(),
            "fix_first": self.fix_first(),
            "findings": [
                f.as_dict(include_evidence=include_evidence)
                for f in self.sorted_findings()
            ],
            "errors": self.errors,
        }
        return json.dumps(payload, indent=2, ensure_ascii=False)


__all__ = [
    "Confidence",
    "Evidence",
    "Field",
    "Finding",
    "Form",
    "Observation",
    "ScanResult",
    "ScanStats",
    "Severity",
    "Target",
]
