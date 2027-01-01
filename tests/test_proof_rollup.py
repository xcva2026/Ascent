"""proof now rolls up per check: which rules only emit fingerprints (P2)."""

from __future__ import annotations

from lowhunt import proof


class Finding:
    def __init__(self, check_id, evidence=None, confidence="firm", meta=None):
        self.check_id = check_id
        self.evidence = evidence
        self.confidence = confidence
        self.meta = meta or {}


class Evidence:
    def __init__(self, response="", note="", matched=()):
        self.response = response
        self.note = note
        self.matched = matched


def test_a_rule_that_only_emits_fingerprints_is_marked_as_such():
    rows = [Finding("LH-NUC-0001", Evidence(matched=("a", "b"))),
            Finding("LH-HDR-001", Evidence(response="HTTP/1.1 200 OK"))]
    summary = proof.summarise(rows)
    assert summary["per_check"]["LH-NUC-0001"] == "fingerprint"
    #: firm + a kept response is differential by contract: only an explicit
    #: confirmed finding (or declared tier) reaches the strongest bucket
    assert summary["per_check"]["LH-HDR-001"] == "differential"


def test_the_weakest_tier_wins_for_a_mixed_rule():
    rows = [Finding("LH-X-001", Evidence(response="body")),
            Finding("LH-X-001", Evidence(matched=("m",)))]
    assert proof.summarise(rows)["per_check"]["LH-X-001"] == "fingerprint"


def test_the_table_lists_checks_with_their_tier():
    rows = [Finding("LH-NUC-0001", Evidence(matched=("a",)))]
    text = proof.render(proof.summarise(rows))
    assert "per-check proof" in text
    assert "LH-NUC-0001" in text and "fingerprint" in text
