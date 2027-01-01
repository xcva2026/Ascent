"""Lowhunt console client - standard library only.

The console API is small enough that a dependency-free client beats a generated
one: four calls cover the normal workflow and the whole file is readable.

    from lowhunt_sdk import Client
    with Client("http://127.0.0.1:8808") as api:
        job = api.start(["https://example.com"], {"max_pages": 40})
        result = api.wait(job, timeout=300)
        print(result["counts"])
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Iterable

_VERSION = "1.0.0b2-500"


class LowhuntError(RuntimeError):
    """Any non-2xx answer from the console API."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"{status}: {message}")
        self.status = status
        self.message = message


#: Anything the console can retry: the target was busy, not wrong.
_RETRY_STATUS = (429, 500, 502, 503, 504)

CLIENT_ID = "python/1.0.0b2-500"


class Client:
    def __init__(
        self,
        base: str = "http://127.0.0.1:8808",
        token: str = "",
        timeout: float = 30.0,
        retries: int = 0,
        backoff: float = 0.5,
    ) -> None:
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.client_id = CLIENT_ID

    # -- plumbing ---------------------------------------------------------- #
    def _once(self, method: str, path: str, payload: Any = None) -> Any:
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(self.base + path, data=data, method=method)
        request.add_header("Content-Type", "application/json")
        request.add_header("X-Lowhunt-Client", self.client_id)
        if self.token:
            request.add_header("X-Lowhunt-Token", self.token)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8")
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            raise LowhuntError(exc.code, detail) from exc

    def _call(self, method: str, path: str, payload: Any = None) -> Any:
        """One call, with retries for the statuses that mean "try again".

        A 404 is an answer, not a hiccup: retrying it wastes the caller's time
        and hides the bug. Only 429 and 5xx are retried, with exponential
        backoff, and the raised error keeps the status the server gave.
        """
        attempt = 0
        while True:
            try:
                return self._once(method, path, payload)
            except LowhuntError as exc:
                if exc.status not in _RETRY_STATUS or attempt >= self.retries:
                    raise
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt >= self.retries:
                    raise
            attempt += 1
            time.sleep(min(5.0, self.backoff * (2 ** (attempt - 1))))

    # -- endpoints --------------------------------------------------------- #
    def meta(self) -> dict[str, Any]:
        return self._call("GET", "/api/v1/meta")

    def file(self, path: str) -> bytes:
        """Download one artefact from the console (a report, a bundle, a HAR).

        Deliberately returns bytes and skips the JSON path: the point of this
        endpoint is the file, and forcing it through json.loads would corrupt
        everything that is not JSON. The path is passed through verbatim; the
        server refuses anything outside its output directory.
        """
        from urllib.parse import quote

        url = self.base.rstrip("/") + "/api/v1/file?path=" + quote(path, safe="")
        request = urllib.request.Request(url, method="GET")
        request.add_header("X-Lowhunt-Client", self.client_id)
        if self.token:
            request.add_header("X-Lowhunt-Token", self.token)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            raise LowhuntError(exc.code, exc.read().decode("utf-8", "replace")) from exc

    def checks(self) -> list[dict[str, Any]]:
        return self._call("GET", "/api/v1/checks")["checks"]

    def start(self, targets: str | Iterable[str], options: dict[str, Any] | None = None,
              checks: list[str] | None = None) -> str:
        payload: dict[str, Any] = {
            "targets": "\n".join(targets) if not isinstance(targets, str) else targets,
            "options": options or {},
        }
        if checks:
            payload["checks"] = checks
        return self._call("POST", "/api/v1/jobs", payload)["id"]

    def job(self, job_id: str, since: int = 0, wait: float = 0.0) -> dict[str, Any]:
        suffix = f"&wait={wait}" if wait else ""
        return self._call("GET", f"/api/v1/jobs/{job_id}?since={since}{suffix}")

    def events(self, job_id: str, since: int = 0) -> list[dict[str, Any]]:
        """Incremental events for a job. Poll with a moving 'since' cursor."""
        return self._call("GET", f"/api/v1/jobs/{job_id}?since={since}").get("events", [])

    def wait(self, job_id: str, timeout: float = 300.0, interval: float = 0.5) -> dict[str, Any]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            snapshot = self.job(job_id)
            if snapshot.get("status") in ("done", "error", "cancelled"):
                return snapshot
            time.sleep(interval)
        raise TimeoutError(f"job {job_id} did not finish in {timeout}s")

    def cancel(self, job_id: str) -> dict[str, Any]:
        return self._call("POST", f"/api/v1/jobs/{job_id}/cancel", {})

    def history(self) -> list[dict[str, Any]]:
        return self._call("GET", "/api/v1/history")["history"]

    def history_one(self, job_id: str) -> dict[str, Any]:
        return self._call("GET", f"/api/v1/history/{job_id}")

    def diff(self, baseline: str, current: str) -> dict[str, Any]:
        return self._call("POST", "/api/v1/diff", {"baseline": baseline, "current": current})

    def findings(self, job_id: str) -> list[dict[str, Any]]:
        snapshot = self.wait(job_id)
        out: list[dict[str, Any]] = []
        for result in snapshot.get("results") or []:
            out.extend(result.get("findings") or [])
        return out

    def close(self) -> None:
        return None

    def __enter__(self) -> "Client":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


__all__ = ["Client", "LowhuntError"]
