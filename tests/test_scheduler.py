"""The scheduler is a queue with a cap, and nothing else (B6)."""

from __future__ import annotations

from lowhunt.webui.scheduler import Scheduler


def test_a_free_slot_runs_immediately_and_the_rest_queue():
    s = Scheduler(capacity=1)
    assert s.submit("a") == "running"
    assert s.submit("b") == "queued"
    assert s.running == ["a"] and s.queued == ["b"]


def test_finishing_admits_the_next_in_fifo_order():
    s = Scheduler(capacity=1)
    s.submit("a"); s.submit("b"); s.submit("c")
    assert s.finish("a") is True
    assert s.next_job() == "b"
    assert s.queued == ["c"]


def test_the_cap_is_never_exceeded():
    s = Scheduler(capacity=2)
    s.submit("a"); s.submit("b"); s.submit("c")
    assert s.next_job() is None
    assert len(s.running) == 2


def test_finishing_an_unknown_job_is_a_no_op():
    s = Scheduler()
    assert s.finish("ghost") is False


def test_resubmitting_a_known_job_does_not_duplicate_it():
    s = Scheduler(capacity=1)
    s.submit("a"); s.submit("b")
    assert s.submit("a") == "running"
    assert s.submit("b") == "queued"
    assert s.queued == ["b"]


def test_snapshot_reports_the_queue():
    s = Scheduler(capacity=1)
    s.submit("a"); s.submit("b"); s.finish("a")
    assert s.snapshot() == {"capacity": 1, "running": [], "queued": ["b"], "finished": 1}
