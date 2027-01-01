"""Job execution for the web UI.

The UI asks for a scan; this module runs it on a worker thread with its own
event loop and publishes JSON-serialisable events as they happen. No third-party
dependency, no subprocess, no shell - the browser drives the same ScanEngine the
CLI uses, so what the UI shows is what the CLI would print.

Design notes worth keeping:

* one thread per job. Scans are I/O bound and few (a human starts one at a
  time); a thread pool would buy nothing but shared-state complexity.
* events are append-only and numbered. The client polls ?since=N and gets
  exactly the tail it has not seen, which survives a dropped poll and makes
  "reconnect" a non-concept.
* cancellation is a real task.cancel() inside the loop, not a flag the engine
  has to observe. The transport closes its client in a finally block.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import threading
import traceback
import uuid
from typing import Any

from lowhunt.checks.contract import BaseCheck
from lowhunt.config import ScanConfig
from lowhunt.engine import ScanEngine
from lowhunt.models import ScanResult
from lowhunt.report import write_all
from lowhunt.webui.scheduler import Scheduler
from lowhunt.utils import LOG, ensure_dir, slugify

#: keep the tail bounded: a 200-page scan emits roughly 200 page events
MAX_EVENTS = 1200
#: reports kept on disk per job
REPORT_FORMATS = ("json", "html", "sarif", "markdown")


class JobError(RuntimeError):
    """Raised when a job cannot be started (bad target, bad options)."""


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def normalise_targets(raw: object) -> list[str]:
    """Accept a list, a comma/space separated string, or a textarea blob."""
    if isinstance(raw, str):
        chunks = raw.replace(",", chr(10)).splitlines()
    elif isinstance(raw, (list, tuple)):
        chunks = [str(item) for item in raw]
    else:
        chunks = []
    out: list[str] = []
    for chunk in chunks:
        value = chunk.strip()
        if not value or value.startswith("#"):
            continue
        if "://" not in value:
            host = value.split("/")[0].split(":")[0]
            loopback = host in ("localhost", "127.0.0.1", "::1")
            private = host.startswith("192.168.") or host.startswith("10.") or host.startswith("172.16.")
            local = loopback or private
            value = ("http://" if local else "https://") + value
        if value not in out:
            out.append(value)
    return out


class Job:
    """One scan run: targets in, events and results out."""

    def __init__(
        self,
        targets: list[str],
        options: dict[str, Any],
        config: Any,
        checks: list[Any],
        output_dir: str,
    ) -> None:
        self.id = uuid.uuid4().hex[:10]
        self.targets = targets
        self.options = options
        self.config = config
        self.checks = checks
        self.output_dir = output_dir
        self.created = _now()
        self.started: str | None = None
        self.finished: str | None = None
        self.status = "queued"          # queued|running|done|error|cancelled
        self.error: str | None = None
        self.events: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self.reports: list[str] = []
        self.detail_files: list[str] = []
        self.progress: dict[str, Any] = {
            "target": None,
            "target_index": 0,
            "targets": len(targets),
            "pages": 0,
            "requests": 0,
            "findings": 0,
            "check_errors": 0,
        }
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task | None = None
        self._thread: threading.Thread | None = None
        self._seen_findings = 0
        #: called once when the thread ends, so the manager can admit the next job
        self.on_done = None

    # -- event plumbing ---------------------------------------------------- #
    def emit(self, kind: str, **payload: Any) -> None:
        with self._lock:
            self.events.append({"n": len(self.events) + 1, "t": _now(), "kind": kind, **payload})
            if len(self.events) > MAX_EVENTS:
                del self.events[: len(self.events) - MAX_EVENTS]

    def snapshot(self, since: int = 0) -> dict[str, Any]:
        with self._lock:
            tail = [e for e in self.events if e["n"] > since]
            return {
                "id": self.id,
                "status": self.status,
                "error": self.error,
                "created": self.created,
                "started": self.started,
                "finished": self.finished,
                "targets": self.targets,
                "progress": dict(self.progress),
                "events": tail,
                "next": self.events[-1]["n"] if self.events else since,
                "results": self.results if self.status in ("done", "cancelled", "error") else [],
                "reports": self.reports,
            }

    def summary(self) -> dict[str, Any]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        risk = 0.0
        for result in self.results:
            for key, value in (result.get("counts") or {}).items():
                counts[key] = counts.get(key, 0) + int(value)
            risk = max(risk, float(result.get("risk_score") or 0))
        return {
            "id": self.id,
            "created": self.created,
            "finished": self.finished,
            "status": self.status,
            "targets": self.targets,
            "counts": counts,
            "findings": sum(counts.values()),
            "risk_score": round(risk, 1),
            "reports": self.reports,
        }

    # -- lifecycle --------------------------------------------------------- #
    def start(self) -> None:
        name = "lowhunt-job-" + self.id
        self._thread = threading.Thread(target=self._thread_main, name=name, daemon=True)
        self._thread.start()

    def cancel(self) -> bool:
        if self.status not in ("queued", "running"):
            return False
        self.status = "cancelled"
        self.emit("warn", message="cancellation requested")
        loop, task = self._loop, self._task
        if loop and task and not loop.is_closed():
            loop.call_soon_threadsafe(task.cancel)
        return True

    def _thread_main(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._run())
        except BaseException:  # pragma: no cover - defensive
            self.status = "error"
            self.error = traceback.format_exc(limit=3)
            self.emit("error", message=self.error)
        finally:
            try:
                self._loop.close()
            except Exception:  # noqa: S110 - a loop that refuses to close is already gone
                pass
            self.finished = self.finished or _now()
            if callable(self.on_done):
                try:
                    self.on_done(self.id)
                except Exception:  # noqa: S110 - a broken callback must not lose the result
                    pass

    async def _run(self) -> None:
        self._task = asyncio.current_task()
        self.status = "running"
        self.started = _now()
        self.emit("start", targets=self.targets, checks=len(self.checks))
        use_evidence = bool(self.options.get("include_evidence", True))
        try:
            for index, raw in enumerate(self.targets, 1):
                if self.status == "cancelled":
                    break
                self.progress["target"] = raw
                self.progress["target_index"] = index
                self.progress["pages"] = 0
                self.emit("target", target=raw, index=index, total=len(self.targets))
                engine = ScanEngine(
                    self.config.for_target(raw),
                    checks=self.checks,
                    on_page=self._on_page,
                    on_finding=self._on_finding,
                )
                result = await engine.scan(raw)
                await self._store(result, use_evidence)
        except asyncio.CancelledError:
            self.status = "cancelled"
            self.emit("warn", message="scan cancelled")
        except Exception as exc:
            self.status = "error"
            self.error = type(exc).__name__ + ": " + str(exc)
            self.emit("error", message=self.error)
        finally:
            if self.status == "running":
                self.status = "done"
            self.finished = _now()
            total = 0
            for result in self.results:
                total += sum(int(v) for v in (result.get("counts") or {}).values())
            self.emit("done", status=self.status, findings=total, reports=self.reports)

    # -- engine callbacks (loop thread) ------------------------------------ #
    def _on_page(self, pages: int, url: str, status: int) -> None:
        self.progress["pages"] = pages
        self.emit("page", pages=pages, url=url, status=status)

    def _on_finding(self, finding: Any) -> None:
        self._seen_findings += 1
        self.progress["findings"] = self._seen_findings
        self.emit(
            "finding",
            check=finding.check_id,
            severity=finding.severity.name.lower(),
            title=finding.title,
            url=finding.url,
        )

    async def _store(self, result: ScanResult, use_evidence: bool) -> None:
        payload = json.loads(result.to_json(include_evidence=use_evidence))
        self.results.append(payload)
        self.progress["requests"] += result.stats.requests
        self.progress["check_errors"] += result.stats.check_errors
        for message in result.errors:
            self.emit("warn", message=message)
        raw_stem = "lowhunt-" + slugify(result.target.host) + "-" + "".join(
            ch for ch in (result.started_at or "") if ch.isdigit()
        )
        stem = "".join(ch for ch in raw_stem if ch.isalnum() or ch in "-_") or ("lowhunt-" + self.id)
        directory = os.path.join(self.output_dir, self.id)
        formats = [f for f in self.options.get("formats", REPORT_FORMATS) if f in REPORT_FORMATS]
        try:
            ensure_dir(directory)
            written = write_all(
                result, formats or ["json"], directory, stem,
                include_evidence=use_evidence,
            )
            self.reports.extend(str(path) for path in written)
            # the JSON report doubles as the history payload: keeping the whole
            # result in history.json made the file grow to hundreds of MB
            self.detail_files.append(
                next((str(path) for path in written if str(path).lower().endswith(".json")), "")
            )
        except Exception as exc:  # pragma: no cover - disk problems
            self.emit("warn", message="could not write report: " + str(exc))
        self.emit(
            "result",
            target=result.target.url,
            counts=result.counts(),
            risk_score=result.risk_score,
            requests=result.stats.requests,
            pages=result.stats.pages,
        )


class JobManager:
    """Owns the running jobs and the on-disk history index."""

    def __init__(self, output_dir: str, capacity: int = 2) -> None:
        self.output_dir = output_dir
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        #: B6: one queue decides who runs. Threads are still per job (the engine
        #: is asyncio), but admission is capped here instead of by whoever posted.
        self.scheduler = Scheduler(capacity=capacity)
        self._history_path = os.path.join(output_dir, "history.json")
        self._history: list[dict[str, Any]] = self._load_history()

    # -- history ----------------------------------------------------------- #
    def _load_history(self) -> list[dict[str, Any]]:
        try:
            with open(self._history_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return [row for row in data if isinstance(row, dict)][:200]
        except (OSError, ValueError):
            return []

    def _save_history(self) -> None:
        try:
            ensure_dir(self.output_dir)
            with open(self._history_path, "w", encoding="utf-8") as fh:
                json.dump(self._history[:200], fh, ensure_ascii=False, indent=1)
        except OSError as exc:
            # A history that cannot be written is worth a line: silence here looks
            # exactly like "no scans yet" on the next start.
            LOG.warning("could not write job history %s: %s", self._history_path, exc)

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)

    def find_history(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            rows = list(self._history)
        for row in rows:
            if row.get("id") == job_id:
                return row
        return None

    # -- jobs -------------------------------------------------------------- #
    def create(self, targets: list[str], options: dict[str, Any],
               config: ScanConfig, checks: list[BaseCheck]) -> Job:
        if not targets:
            raise JobError("no target given")
        if not checks:
            raise JobError("no check selected")
        job = Job(targets, options, config, checks, self.output_dir)
        job.on_done = self._release
        with self._lock:
            self._jobs[job.id] = job
        if self.scheduler.submit(job.id) == "running":
            job.start()
        else:
            job.status = "queued"
            job.emit("info", message="queued behind %d running job(s)"
                     % len(self.scheduler.running))
        return job

    def _release(self, job_id: str) -> None:
        """A job finished: free its slot and admit the next one in FIFO order."""
        self.scheduler.finish(job_id)
        nxt = self.scheduler.next_job()
        while nxt is not None:
            job = self._jobs.get(nxt)
            if job is None or job.status != "queued":
                self.scheduler.finish(nxt)
            else:
                job.start()
                break
            nxt = self.scheduler.next_job()

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def cancel(self, job_id: str) -> bool:
        job = self._jobs.get(job_id)
        return bool(job and job.cancel())

    def reap(self) -> None:
        """Fold finished jobs into the history index (called on GET /history).

        Details live in the JSON report on disk; history keeps summary rows only.
        Jobs are also dropped an hour after they finish so the dict cannot grow
        for the lifetime of the process.
        """
        # reap() runs on every GET /history, from a ThreadingHTTPServer, so two
        # requests can interleave: both compute the same `known` set, both insert,
        # and the truncation line drops whatever the other thread just added.
        with self._lock:
            finished = [j for j in self._jobs.values()
                        if j.status in ("done", "cancelled", "error")]
            known = {row.get("id") for row in self._history}
            changed = False
            for job in finished:
                if job.id in known:
                    continue
                row = job.summary()
                row["detail_files"] = [p for p in job.detail_files if p]
                self._history.insert(0, row)
                known.add(job.id)
                changed = True
            if changed:
                self._save_history()
            self._history = self._history[:100]
        self._drop_stale_jobs()

    def _drop_stale_jobs(self) -> None:
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
        with self._lock:
            for job_id, job in list(self._jobs.items()):
                if job.status not in ("done", "cancelled", "error") or not job.finished:
                    continue
                try:
                    finished = dt.datetime.fromisoformat(job.finished)
                except ValueError:
                    continue
                if finished < cutoff:
                    self._jobs.pop(job_id, None)

    def load_detail(self, job_id: str) -> list[dict[str, Any]]:
        """Read the stored JSON report for a history row (empty when pruned)."""
        row = self.find_history(job_id) or {}
        for path in row.get("detail_files") or []:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    payload = json.load(fh)
                return [payload]
            except (OSError, ValueError):
                continue
        return []


__all__ = ["Job", "JobError", "JobManager", "MAX_EVENTS", "REPORT_FORMATS", "normalise_targets"]
