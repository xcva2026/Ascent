"""Feedback: a human decision has to survive into the next report."""

from __future__ import annotations

import os
import tempfile

import pytest

from lowhunt import feedback, store
from lowhunt.models import Finding, Severity


def _store_with_one_finding() -> tuple[str, Finding]:
    path = os.path.join(tempfile.mkdtemp(), "f.db")
    conn = store.connect(path)
    finding = Finding(check_id="LH-HDR-001", title="Missing header",
                      severity=Severity.LOW, url="http://h/a", summary="no CSP")
    store.import_report(conn, {
        "target": {"host": "h", "url": "http://h"},
        "findings": [dict(finding.as_dict(), fingerprint=finding.fingerprint)],
    })
    conn.close()
    return path, finding


def test_a_decision_is_stored_and_read_back() -> None:
    path, finding = _store_with_one_finding()
    book = feedback.Feedback(path)
    assert book.mark(finding.fingerprint, "false_positive", "page copy") is True
    known = book.known()
    assert known[finding.fingerprint] == {"status": "false_positive", "note": "page copy"}


def test_an_unknown_status_is_refused() -> None:
    path, finding = _store_with_one_finding()
    book = feedback.Feedback(path)
    with pytest.raises(ValueError):
        book.mark(finding.fingerprint, "looks_bad", "")


def test_a_marked_finding_is_tagged_not_deleted() -> None:
    path, finding = _store_with_one_finding()
    book = feedback.Feedback(path)
    book.mark(finding.fingerprint, "false_positive", "page copy")
    assert book.annotate([finding]) == 1
    assert finding.tags == ("known",)                     # still reported
    assert finding.meta["feedback"]["status"] == "false_positive"
    assert finding.meta["feedback_suppressed"] is True


def test_an_accepted_finding_is_tagged_but_not_suppressed() -> None:
    path, finding = _store_with_one_finding()
    book = feedback.Feedback(path)
    book.mark(finding.fingerprint, "accepted", "known risk")
    book.annotate([finding])
    assert finding.meta["feedback_suppressed"] is False


def test_an_unrelated_finding_is_left_alone() -> None:
    path, _ = _store_with_one_finding()
    book = feedback.Feedback(path)
    other = Finding(check_id="LH-XSS-001", title="reflection", severity=Severity.LOW,
                    url="http://h/b", summary="echoed")
    assert book.annotate([other]) == 0
    assert other.tags == ()
    assert other.meta == {}


def test_tagging_twice_does_not_duplicate() -> None:
    path, finding = _store_with_one_finding()
    book = feedback.Feedback(path)
    book.mark(finding.fingerprint, "wontfix", "by design")
    book.annotate([finding])
    book.annotate([finding])
    assert finding.tags == ("known",)


def test_stats_counts_what_is_marked() -> None:
    path, finding = _store_with_one_finding()
    book = feedback.Feedback(path)
    book.mark(finding.fingerprint, "false_positive", "")
    stats = book.stats()
    assert stats["total"] == 1
    assert stats["marked"] == 1
    assert stats["by_status"]["false_positive"] == 1


def test_the_scan_flags_exist() -> None:
    from lowhunt.cli.parser import build_parser

    args = build_parser().parse_args(["scan", "-u", "http://h",
                                      "--feedback-db", "x.db", "--cache-db", "c.db",
                                      "--cache-ttl", "60"])
    assert args.feedback_db == "x.db"
    assert args.cache_ttl == 60.0
