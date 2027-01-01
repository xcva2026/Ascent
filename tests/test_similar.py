"""Similarity has to be explainable, or it cannot be trusted to suppress anything."""

from __future__ import annotations

import os
import tempfile

from lowhunt import similar, store


def test_a_concrete_id_is_folded_away() -> None:
    assert similar.path_shape("http://h/users/42/orders?x=1") == "/users/{id}/orders"
    assert similar.path_shape("http://h/") == "/"


def test_a_uuid_is_folded_away() -> None:
    url = "http://h/u/9f8e7d6c-1234-5678-9abc-def012345678/edit"
    assert similar.path_shape(url) == "/u/{id}/edit"


def test_stopwords_and_numbers_carry_no_signal() -> None:
    assert similar.tokens("Missing Content-Security-Policy header 404") == {
        "content", "header", "policy", "security"}


def test_empty_side_is_zero_not_one() -> None:
    assert similar.overlap(set(), {"a"}) == 0.0


def test_the_same_check_and_title_scores_high() -> None:
    rows = [{"fingerprint": "f1", "check_id": "LH-HDR-003", "url": "http://h/a",
             "title": "Missing Content-Security-Policy header", "status": "fixed"}]
    target = {"fingerprint": "t", "check_id": "LH-HDR-003", "url": "http://h/a",
              "title": "Content-Security-Policy header missing"}
    hits = similar.Ranker().rank(target, rows)
    assert len(hits) == 1
    assert hits[0].score > 0.8
    assert "same check" in hits[0].why
    assert "same path shape" in hits[0].why


def test_an_unrelated_finding_is_not_returned() -> None:
    rows = [{"fingerprint": "f2", "check_id": "LH-XSS-001", "url": "http://h/q",
             "title": "Unescaped reflection in q", "status": "open"}]
    target = {"fingerprint": "t", "check_id": "LH-HDR-003", "url": "http://h/a",
              "title": "Missing Content-Security-Policy header"}
    assert similar.Ranker().rank(target, rows) == []


def test_itself_is_never_its_own_match() -> None:
    row = {"fingerprint": "same", "check_id": "LH-HDR-003", "url": "http://h/a",
           "title": "Missing Content-Security-Policy header"}
    assert similar.Ranker().rank(dict(row), [row]) == []


def test_a_different_host_is_stated_out_loud() -> None:
    rows = [{"fingerprint": "f1", "check_id": "LH-HDR-003", "url": "http://other/a",
             "title": "Missing Content-Security-Policy header", "status": "open"}]
    target = {"fingerprint": "t", "check_id": "LH-HDR-003", "url": "http://h/a",
              "title": "Missing Content-Security-Policy header"}
    hits = similar.Ranker().rank(target, rows)
    assert "different host" in hits[0].why


def test_the_token_cache_is_reused_and_survives_a_restart() -> None:
    path = os.path.join(tempfile.mkdtemp(), "s.db")
    conn = store.connect(path)
    ranker = similar.Ranker(conn)
    first = ranker.tokens_for("f1", "Missing Content-Security-Policy header")
    second = similar.Ranker(conn).tokens_for("f1", "something else entirely")
    assert second == first          # read back from kb_cache, not recomputed
    assert similar.Ranker(conn).conn.execute(
        "SELECT COUNT(*) FROM kb_cache").fetchone()[0] == 1
