"""B6: the console admits jobs through one queue, not one thread per post."""

from __future__ import annotations

from lowhunt.webui.jobs import Job, JobManager


class FakeJob(Job):
    """A job that records when it ran and can be finished by hand."""

    def __init__(self, name: str) -> None:
        self.id = name
        self.status = "queued"
        self.started = False

    def start(self) -> None:
        self.started = True
        self.status = "running"


def manager(capacity: int = 1) -> JobManager:
    made = JobManager("/tmp/lowhunt-sched-test", capacity=capacity)
    return made


def test_the_first_job_runs_and_the_rest_queue():
    made = manager(capacity=1)
    first = made.scheduler.submit("a")
    second = made.scheduler.submit("b")
    assert (first, second) == ("running", "queued")
    assert made.scheduler.running == ["a"] and made.scheduler.queued == ["b"]


def test_release_admits_the_next_job_and_starts_it():
    made = manager(capacity=1)
    made._jobs["a"] = FakeJob("a")
    made._jobs["b"] = FakeJob("b")
    made._jobs["a"].start()
    made._jobs["b"].status = "queued"
    made.scheduler.submit("a")
    made.scheduler.submit("b")
    made._release("a")
    assert made._jobs["b"].started is True
    assert made.scheduler.running == ["b"]


def test_a_finished_job_that_is_already_gone_does_not_block_the_queue():
    made = manager(capacity=1)
    made._jobs["b"] = FakeJob("b")
    made._jobs["b"].status = "queued"
    made.scheduler.submit("ghost")
    made.scheduler.submit("b")
    made._release("ghost")
    assert made.scheduler.running == ["b"]
