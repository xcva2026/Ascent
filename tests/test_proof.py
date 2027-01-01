"""The proof tier must be derivable, overridable and honest about its own limits."""

from __future__ import annotations

from lowhunt import proof


class _Evidence:
    def __init__(self, request="", response="", note="", matched=()):
        self.request = request
        self.response = response
        self.note = note
        self.matched = tuple(matched)


class _Finding:
    def __init__(self, check_id="LH-TST-001", confidence="confirmed", evidence=None,
                 meta=None, summary=""):
        self.check_id = check_id
        self.confidence = confidence
        self.evidence = evidence or _Evidence()
        self.meta = meta or {}
        self.summary = summary


def test_catalogue_rows_are_fingerprints_whatever_their_confidence():
    row = _Finding(check_id="LH-NUC-2928", confidence="confirmed",
                   evidence=_Evidence(response="root:x:0:0"))
    assert proof.classify(row) is proof.Proof.FINGERPRINT


def test_a_confirmed_finding_with_a_response_is_confirmed():
    row = _Finding(evidence=_Evidence(request="GET /", response="HTTP/1.1 200 OK"))
    assert proof.classify(row) is proof.Proof.CONFIRMED


def test_a_hedged_finding_with_a_response_still_shows_an_observation():
    row = _Finding(confidence="tentative", evidence=_Evidence(response="allow: GET, PUT"))
    assert proof.classify(row) is proof.Proof.DIFFERENTIAL


def test_markers_without_a_response_stay_fingerprints():
    row = _Finding(confidence="tentative", evidence=_Evidence(matched=("jenkins",)))
    assert proof.classify(row) is proof.Proof.FINGERPRINT


def test_a_declared_tier_wins_over_the_heuristic():
    row = _Finding(check_id="LH-NUC-0001", confidence="confirmed",
                   evidence=_Evidence(response="x"),
                   meta={"proof": "differential"})
    assert proof.classify(row) is proof.Proof.DIFFERENTIAL


def test_an_unknown_declared_value_is_ignored():
    row = _Finding(confidence="confirmed", evidence=_Evidence(response="x"),
                   meta={"proof": "definitely-proven"})
    assert proof.classify(row) is proof.Proof.CONFIRMED


def test_weakest_picks_the_least_proven_and_defaults_to_fingerprint():
    assert proof.weakest([proof.Proof.CONFIRMED, proof.Proof.FINGERPRINT]) is proof.Proof.FINGERPRINT
    assert proof.weakest([]) is proof.Proof.FINGERPRINT


def test_summarise_counts_every_tier_and_reports_the_weakest():
    findings = [
        _Finding(evidence=_Evidence(response="ok")),
        _Finding(check_id="LH-NUC-0002", confidence="confirmed", evidence=_Evidence(response="x")),
    ]
    summary = proof.summarise(findings)
    assert summary["total"] == 2
    assert summary["counts"]["confirmed"] == 1
    assert summary["counts"]["fingerprint"] == 1
    assert summary["weakest"] == "fingerprint"


def test_render_lists_the_tiers_and_an_optional_sample():
    findings = [_Finding(evidence=_Evidence(response="ok"), summary="one")]
    text = proof.render(proof.summarise(findings), limit=3, findings=findings)
    assert "confirmed" in text and "fingerprint" in text
    assert "weakest findings" in text
