"""One event loop, one queue (roadmap B6).

The console used to start a thread per job. Threads are fine for ten jobs and a
millstone for two hundred: no cap, no fairness, and no way to say "how many are
running" without walking a list under a lock.

This scheduler is the queue, written as plain synchronous state so the semantics
can be tested without an event loop: FIFO admission, a concurrency cap, explicit
completion, and a snapshot the API can serialise.
"""

from __future__ import annotations

from collections import deque


class Scheduler:
    """FIFO queue with a hard concurrency cap."""

    def __init__(self, capacity: int = 2) -> None:
        self.capacity = max(1, int(capacity))
        self._queue: deque = deque()
        self._running: dict = {}
        self._done: list = []

    # -- admission --------------------------------------------------------- #

    def submit(self, job_id: str) -> str:
        """Queue a job; returns "running" when a slot was free, else "queued"."""
        if job_id in self._running or job_id in self._queue:
            return "running" if job_id in self._running else "queued"
        if len(self._running) < self.capacity:
            self._running[job_id] = True
            return "running"
        self._queue.append(job_id)
        return "queued"

    def next_job(self):
        """Admit the next queued job if a slot is free, else None."""
        if len(self._running) >= self.capacity or not self._queue:
            return None
        job_id = self._queue.popleft()
        self._running[job_id] = True
        return job_id

    def finish(self, job_id: str) -> bool:
        """Release a slot; False when the id was not running."""
        if job_id not in self._running:
            return False
        del self._running[job_id]
        self._done.append(job_id)
        return True

    # -- introspection ----------------------------------------------------- #

    @property
    def running(self) -> list:
        return list(self._running)

    @property
    def queued(self) -> list:
        return list(self._queue)

    def snapshot(self) -> dict:
        return {"capacity": self.capacity, "running": self.running,
                "queued": self.queued, "finished": len(self._done)}


__all__ = ["Scheduler"]
