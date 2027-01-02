"""Local web UI server: stdlib only, one file, no build step.

Why not Flask/FastAPI: the tool ships as a single tree that must run on a bare
interpreter (see README). A 400-line handler over http.server keeps that promise
and removes an install step the user cannot perform offline.

Endpoints (all JSON, all under /api/v1):

    GET  meta                     version, counts, defaults, formats
    GET  checks                   check catalogue (id, severity, tags, summary)
    POST jobs                     start a scan
    GET  jobs/<id>?since=N        status + event tail + results when finished
    POST jobs/<id>/cancel         cancel
    GET  history                  past runs (persisted in reports/ui/history.json)
    GET  history/<id>             one stored run with findings
    POST diff                     compare two stored runs
    GET  file?path=...            fetch a generated report (sandboxed to output dir)

The server binds loopback by default: this is a single-user tool, not a service.
"""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import posixpath
import secrets
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable

from lowhunt import __version__
from lowhunt import i18n
from lowhunt.config import ScanConfig
from lowhunt.registry import discover, select
from lowhunt import repro
from lowhunt.webui.jobs import JobError, JobManager, normalise_targets

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
MAX_BODY = 256 * 1024


def _clamp(value: Any, low: float, high: float, fallback: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return fallback
    return max(low, min(high, number))


def _pairs(raw: Any) -> dict[str, str]:
    """Parse "A: 1" lines (headers) or "a=1; b=2" (cookies)."""
    out: dict[str, str] = {}
    if not isinstance(raw, str):
        return out
    text = raw.strip()
    if not text:
        return out
    for line in text.replace(";", chr(10)).splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
        elif "=" in line:
            key, _, value = line.partition("=")
        else:
            continue
        key, value = key.strip(), value.strip()
        if key:
            out[key] = value
    return out


def _profile(raw: Any) -> str:
    """One of quick/standard/full; anything else falls back to full."""
    name = str(raw or "full").strip().lower()
    return name if name in ("quick", "standard", "full") else "full"


def build_config(options: dict[str, Any]) -> ScanConfig:
    """UI options -> ScanConfig. Every bound here is deliberate: the browser must
    not be able to ask for 500 concurrent workers against a stranger's site."""
    base = ScanConfig()
    merged = base.merged({
        "concurrency": int(_clamp(options.get("concurrency"), 1, 40, 10)),
        "rate": _clamp(options.get("rate"), 0, 200, 15.0),
        "max_pages": int(_clamp(options.get("max_pages"), 1, 2000, 80)),
        "max_depth": int(_clamp(options.get("max_depth"), 0, 10, 3)),
        "timeout": _clamp(options.get("timeout"), 1, 60, 15.0),
        "max_requests": int(_clamp(options.get("max_requests"), 50, 20000, 3000)),
        "min_severity": str(options.get("min_severity") or "info").lower(),
        # The console offers a profile selector; without this line it was a
        # decoration and every run was the full 2028-check catalogue.
        "profile": _profile(options.get("profile")),
        "aggressive": bool(options.get("aggressive")),
        "verify_tls": bool(options.get("verify_tls")),
        "respect_robots": bool(options.get("respect_robots", True)),
        "crawl_subdomains": bool(options.get("crawl_subdomains", True)),
        "include_evidence": bool(options.get("include_evidence", True)),
        "extra_headers": _pairs(options.get("headers")) or None,
        "cookies": _pairs(options.get("cookies")) or None,
        "formats": ["json"] if options.get("formats") is None else list(options["formats"]),
        "log_level": "info",
    })
    auth = options.get("auth")
    if isinstance(auth, dict) and str(auth.get("login_url") or "").strip():
        merged = merged.merged({"auth": {
            "login_url": str(auth.get("login_url")),
            "username": str(auth.get("username") or ""),
            "password": str(auth.get("password") or ""),
            "user_field": str(auth.get("user_field") or "username"),
            "pass_field": str(auth.get("pass_field") or "password"),
            "success_marker": str(auth.get("success_marker") or ""),
            "protected_paths": [str(p) for p in (auth.get("protected_paths") or []) if str(p).strip()],
        }})
    return merged


class Api:
    """Route table + handlers, kept free of socket details so it is testable."""

    def __init__(self, output_dir: str, token: str = "") -> None:
        self.manager = JobManager(output_dir)
        self.output_dir = os.path.abspath(output_dir)
        #: required for every /api call when the console listens beyond loopback
        self.token = token

    # -- helpers ----------------------------------------------------------- #
    def _json(self, payload: Any, status: int = 200) -> tuple[int, bytes, str]:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        return status, body, "application/json; charset=utf-8"

    def _error(self, message: str, status: int = 400) -> tuple[int, bytes, str]:
        return self._json({"error": message}, status)

    # -- routes ------------------------------------------------------------ #
    def meta(self) -> tuple[int, bytes, str]:
        checks = discover()
        return self._json({
            "tool": "lowhunt",
            "version": __version__,
            "checks": len(checks),
            "formats": ["json", "html", "sarif", "markdown"],
            "severities": ["critical", "high", "medium", "low", "info"],
            "defaults": {
                "concurrency": 10, "rate": 15, "max_pages": 80, "max_depth": 3,
                "min_severity": "info", "timeout": 15,
            },
        })

    def checks(self) -> tuple[int, bytes, str]:
        zh = getattr(i18n, "CHECKS_ZH", {}) or {}
        ja = getattr(i18n, "CHECKS_JA", {}) or {}
        from lowhunt.checks.contract import registry_snapshot

        metas = discover()
        classes = registry_snapshot()   # after discover(), which imports the modules
        rows = []
        for meta in metas:
            # Catalogue rows know where their severity came from and what kind of
            # evidence they look for; a hand-written check has neither, and saying
            # so is more useful than inventing a value.
            entry = getattr(classes.get(meta.id), "entry", None)
            rows.append({
                "id": meta.id,
                "name": meta.name,
                "name_zh": zh.get(meta.id) or meta.name,
                "name_ja": ja.get(meta.id) or meta.name,
                "severity": meta.severity.name.lower(),
                "tags": list(meta.tags),
                "cwe": list(meta.cwe),
                "owasp": list(meta.owasp),
                "summary": meta.summary,
                "remediation": meta.remediation,
                "cost": meta.cost,
                "aggressive": bool(meta.aggressive),
                "severity_source": getattr(entry, "severity_source", ""),
                "signal": getattr(entry, "signal", ""),
            })
        rows.sort(key=lambda row: (row["id"]))
        return self._json({"checks": rows})

    def create_job(self, body: dict[str, Any]) -> tuple[int, bytes, str]:
        try:
            targets = normalise_targets(body.get("targets"))
            options = body.get("options") if isinstance(body.get("options"), dict) else {}
            config = build_config(options)
            config.targets = targets
            problems = [p for p in config.validate() if "no targets" not in p]
            if problems:
                return self._error("; ".join(problems))
            wanted = body.get("checks")
            check_ids = [str(c) for c in wanted] if isinstance(wanted, list) and wanted else None
            checks = select(config, check_ids=check_ids)
            job = self.manager.create(targets, options, config, checks)
        except JobError as exc:
            return self._error(str(exc))
        except KeyError as exc:
            return self._error(f"unknown check: {exc}")
        except ValueError as exc:
            return self._error(str(exc))
        return self._json({"id": job.id, "targets": targets}, 202)

    def job_wait(self, job_id: str, since: int = 0, wait: float = 0.0) -> tuple[int, bytes, str]:
        """Long-poll variant: block until there is news, the job ends, or wait expires.

        Capped at 30s so a client cannot hold a handler thread indefinitely.
        """
        if wait <= 0:
            return self.job(job_id, since)
        deadline = time.time() + min(wait, 30.0)
        while True:
            triple = self.job(job_id, since)
            payload = json.loads(triple[1])
            fresh = bool(payload.get("events"))
            if fresh or payload.get("status") in ("done", "error", "cancelled"):
                return triple
            if time.time() >= deadline:
                return triple
            time.sleep(0.05)

    def job(self, job_id: str, since: int) -> tuple[int, bytes, str]:
        job = self.manager.get(job_id)
        if job is None:
            return self._error("unknown job", 404)
        return self._json(job.snapshot(since))

    def cancel(self, job_id: str) -> tuple[int, bytes, str]:
        if not self.manager.cancel(job_id):
            return self._error("job is not running", 409)
        return self._json({"id": job_id, "status": "cancelled"})

    def history(self) -> tuple[int, bytes, str]:
        self.manager.reap()
        rows = []
        for row in self.manager.history():
            rows.append({k: v for k, v in row.items() if k != "detail"})
        return self._json({"history": rows})

    def history_one(self, job_id: str) -> tuple[int, bytes, str]:
        self.manager.reap()
        row = self.manager.find_history(job_id) or {}
        if not row:
            job = self.manager.get(job_id)
            if job is None:
                return self._error("unknown job", 404)
            return self._json(job.snapshot())
        if "detail" not in row:
            row = dict(row)
            row["detail"] = self.manager.load_detail(job_id)
        return self._json(row)

    def diff(self, body: dict[str, Any]) -> tuple[int, bytes, str]:
        from lowhunt.diff import diff_files
        self.manager.reap()
        paths = []
        for key in ("baseline", "current"):
            value = str(body.get(key) or "")
            row = self.manager.find_history(value)
            if row is None:
                return self._error(f"unknown {key}: {value}", 404)
            files = [p for p in row.get("reports", []) if str(p).lower().endswith(".json")]
            if not files:
                return self._error(f"{key} has no JSON report to compare")
            paths.append(files[0])
        try:
            result = diff_files(paths[0], paths[1])
        except (OSError, ValueError) as exc:
            return self._error(str(exc))
        return self._json({
            "json": json.loads(result.to_json()),
            "markdown": result.render_markdown(),
        })

    def _report_paths(self, job_id: str) -> list[str]:
        """Report files for a run: from history, or live from the job if still
        too fresh to have been reaped into history.json."""
        row = self.manager.find_history(job_id)
        if row is not None:
            return [str(p) for p in row.get("reports", [])]
        job = self.manager.get(job_id)
        return [str(p) for p in (job.reports if job else [])]

    def _stored_findings(self, job_id: str) -> list[dict[str, Any]]:
        """Flat list of findings for a run, in stored report order.

        `load_detail` returns one payload per target (a list of result dicts),
        not a list of findings - indexing it directly handed back the whole
        result, so every field read off it (url, evidence) came back empty.
        """
        detail = self.manager.load_detail(job_id) or []
        if isinstance(detail, dict):
            detail = [detail]
        findings: list[dict[str, Any]] = []
        for item in detail:
            if isinstance(item, dict) and isinstance(item.get("findings"), list):
                findings.extend(item["findings"])
        if not findings:
            job = self.manager.get(job_id)
            for result in (getattr(job, "results", None) or []):
                if isinstance(result, dict) and isinstance(result.get("findings"), list):
                    findings.extend(result["findings"])
        return findings

    def report(self, job_id: str, fmt: str = "html") -> tuple[int, bytes, str]:
        """Serve a finished report inline, so the console can open it in a tab."""
        reports = self._report_paths(job_id)
        if not reports and self.manager.find_history(job_id) is None and self.manager.get(job_id) is None:
            return self._error("unknown run", 404)
        suffix = "." + fmt.lstrip(".")
        for path in reports:
            if str(path).lower().endswith(suffix) and os.path.isfile(path):
                ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
                if fmt == "html":
                    ctype = "text/html; charset=utf-8"
                with open(path, "rb") as fh:
                    return 200, fh.read(), ctype
        return self._error("this run produced no " + fmt + " report", 404)

    def repro(self, job_id: str, index: str) -> tuple[int, bytes, str]:
        """A copy-pasteable curl for one finding: the last mile of triage."""
        if self.manager.find_history(job_id) is None and self.manager.get(job_id) is None:
            return self._error("unknown run", 404)
        findings = self._stored_findings(job_id)
        try:
            finding = findings[int(index)]
        except (ValueError, IndexError):
            return self._error("no such finding", 404)
        url = str(finding.get("url") or "")
        request = (finding.get("evidence") or {}).get("request") or ""
        command, note = repro.command_for(url=url, request=request)
        method = repro.method_of(request)
        return self._json({
            "check": finding.get("check"),
            "title": finding.get("title"),
            "method": method,
            "url": url,
            "command": command,
            "note": note,
        })

    def triage(self, body: dict[str, Any]) -> tuple[int, bytes, str]:
        """Summarise the newest report with a local Ollama model."""
        from lowhunt import triage as triage_mod

        model = str(body.get("model") or "").strip()
        if not model:
            return self._error("pick a model first")
        rows = self.manager.history()
        if not rows:
            return self._error("no finished scan yet")
        reports = [p for p in rows[0].get("reports", []) if str(p).lower().endswith(".json")]
        if not reports:
            return self._error("the newest run has no JSON report")
        try:
            with open(reports[0], "r", encoding="utf-8") as handle:
                report = json.load(handle)
        except (OSError, ValueError) as exc:
            return self._error("cannot read the report: " + str(exc))
        try:
            text = triage_mod.triage(report, model, timeout=180.0,
                                     lang=str(body.get("lang") or "en"))
        except triage_mod.TriageUnavailable as exc:
            return self._error(str(exc), 502)
        return self._json({"model": model, "summary": text})

    def explain(self, body: dict[str, Any]) -> tuple[int, bytes, str]:
        """Explain one finding with the local model."""
        from lowhunt import triage as triage_mod

        model = str(body.get("model") or "").strip()
        job_id = str(body.get("job") or "").strip()
        if not model or not job_id:
            return self._error("model and job are required")
        findings = self._stored_findings(job_id)
        try:
            finding = findings[int(body.get("index", 0))]
        except (ValueError, IndexError):
            return self._error("no such finding", 404)
        try:
            text = triage_mod.explain(finding, model, lang=str(body.get("lang") or "en"))
        except triage_mod.TriageUnavailable as exc:
            return self._error(str(exc), 502)
        return self._json({"model": model, "explanation": text})

    def models(self) -> tuple[int, bytes, str]:
        from lowhunt import triage as triage_mod

        try:
            return self._json({"models": triage_mod.models()})
        except triage_mod.TriageUnavailable as exc:
            return self._json({"models": [], "error": str(exc)})

    def file(self, raw_path: str) -> tuple[int, bytes, str]:
        path = os.path.abspath(os.path.join(self.output_dir, raw_path))
        if not path.startswith(self.output_dir + os.sep) or not os.path.isfile(path):
            return self._error("not found", 404)
        ctype = mimetypes.guess_type(path)[0] or "application/octet-stream"
        with open(path, "rb") as fh:
            return 200, fh.read(), ctype


class Handler(BaseHTTPRequestHandler):
    server_version = "lowhunt-ui/" + __version__
    protocol_version = "HTTP/1.1"

    api: Api = None  # type: ignore[assignment]

    # -- plumbing ---------------------------------------------------------- #
    def log_message(self, *args: Any) -> None:  # quiet by design
        pass

    # -- connection hygiene ------------------------------------------------ #
    def handle(self) -> None:
        """A browser closing a keep-alive socket is normal, not an error.

        http.server lets the resulting ConnectionResetError escape, and
        socketserver prints a full traceback for every cancelled preconnect -
        in an IDE console that reads like the server is broken. Swallow the
        four disconnect shapes here; anything else still reaches the log.
        """
        try:
            super().handle()
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            self.close_connection = True

    def handle_one_request(self) -> None:
        try:
            super().handle_one_request()
        except (ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def _send(self, status: int, payload: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > MAX_BODY:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _static(self, relative: str) -> None:
        rel = relative.lstrip("/") or "index.html"
        target = os.path.abspath(os.path.join(STATIC_DIR, rel))
        if not target.startswith(STATIC_DIR + os.sep) and target != STATIC_DIR:
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if not os.path.isfile(target):
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(target, "rb") as fh:
            self._send(200, fh.read(), ctype)

    # -- verbs ------------------------------------------------------------- #
    def _authorised(self, query: dict) -> bool:
        if not self.api.token:
            return True
        supplied = self.headers.get("X-Lowhunt-Token") or (query.get("token") or [""])[0]
        return hmac.compare_digest(str(supplied), self.api.token)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = posixpath.normpath(urllib.parse.unquote(parsed.path))
        query = urllib.parse.parse_qs(parsed.query)
        api = self.api
        if path in ("/", "/index.html"):
            self._static("index.html")
            return
        if path.startswith("/static/"):
            self._static(path[len("/static/"):])
            return
        if not path.startswith("/api/v1/"):
            self._static(path)
            return
        if not self._authorised(query):
            self._reply(api._error("missing or wrong token", 401))
            return
        tail = path[len("/api/v1/"):].strip("/")
        if tail == "meta":
            self._reply(api.meta())
        elif tail == "checks":
            self._reply(api.checks())
        elif tail == "history":
            self._reply(api.history())
        elif tail == "models":
            self._reply(api.models())
        elif tail.startswith("history/"):
            self._reply(api.history_one(tail.split("/", 1)[1]))
        elif tail.startswith("jobs/"):
            job_id = tail.split("/", 1)[1]
            if job_id.endswith("/cancel"):
                self._reply(api.cancel(job_id[: -len("/cancel")]))
            else:
                try:
                    since = int((query.get("since") or ["0"])[0])
                except ValueError:
                    since = 0
                try:
                    wait = float((query.get("wait") or ["0"])[0])
                except ValueError:
                    wait = 0.0
                self._reply(api.job_wait(job_id, since, wait))
        elif tail.startswith("report/"):
            job_id = tail.split("/", 1)[1]
            self._reply(api.report(job_id, (query.get("fmt") or ["html"])[0]))
        elif tail.startswith("repro/"):
            job_id = tail.split("/", 1)[1]
            self._reply(api.repro(job_id, (query.get("i") or ["0"])[0]))
        elif tail == "file":
            self._reply(api.file((query.get("path") or [""])[0]))
        else:
            self._reply(api._error("unknown endpoint", 404))

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = posixpath.normpath(parsed.path)
        api = self.api
        body = self._body()
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path.startswith("/api/v1/") and not self._authorised(query):
            self._reply(api._error("missing or wrong token", 401))
            return
        if path == "/api/v1/jobs":
            self._reply(api.create_job(body))
        elif path.endswith("/cancel") and path.startswith("/api/v1/jobs/"):
            job_id = path[len("/api/v1/jobs/"): -len("/cancel")].strip("/")
            self._reply(api.cancel(job_id))
        elif path == "/api/v1/diff":
            self._reply(api.diff(body))
        elif path == "/api/v1/triage":
            self._reply(api.triage(body))
        elif path == "/api/v1/explain":
            self._reply(api.explain(body))
        else:
            self._reply(api._error("unknown endpoint", 404))

    do_HEAD = do_GET

    def _reply(self, triple: tuple[int, bytes, str]) -> None:
        status, payload, ctype = triple
        self._send(status, payload, ctype)


def serve(
    host: str = "127.0.0.1",
    port: int = 8808,
    *,
    output_dir: str = "reports/ui",
    open_browser: bool = False,
    lang: str = "zh",
    token: str = "",
) -> int:
    """Run the UI until interrupted. Returns a process exit code."""
    i18n.set_language(lang)
    loopback = host in ("127.0.0.1", "localhost", "::1")
    if not loopback and not token:
        # a console that can start scans must not be open to the LAN
        token = secrets.token_urlsafe(12)
    handler = type("BoundHandler", (Handler,), {"api": Api(output_dir, token=token)})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    suffix = f"?token={token}" if token else ""
    url = f"http://{host}:{server.server_address[1]}/{suffix}"
    print(f"lowhunt ui  {url}")
    print(f"  输出目录  {os.path.abspath(output_dir)}")
    print("  Ctrl+C 停止")
    if open_browser:
        threadingTimer = threading.Timer(0.4, lambda: webbrowser.open(url))
        threadingTimer.daemon = True
        threadingTimer.start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        server.shutdown()
        server.server_close()
    return 0


__all__ = ["Api", "Handler", "build_config", "serve"]
