"""CNAME takeover fingerprints are a suffix question, not a DNS one (A9)."""

from __future__ import annotations

from lowhunt import takeover


def test_a_claimable_service_is_recognised():
    claimable, service, why = takeover.fingerprint("shop.example.com", "acme.s3.amazonaws.com")
    assert claimable is True
    assert service == "AWS S3"
    assert "s3.amazonaws.com" in why


def test_a_suffix_must_be_a_label_boundary():
    assert takeover.classify("evil-s3.amazonaws.com.attacker.net") == ""
    assert takeover.classify("notgithub.io") == ""


def test_trailing_dot_and_case_do_not_matter():
    assert takeover.classify("Acme.GitHub.IO.") == "GitHub Pages"


def test_an_own_domain_is_not_claimable():
    claimable, service, why = takeover.fingerprint("a.example.com", "b.example.com")
    assert claimable is False and service == ""
    assert "not a claimable service" in why


def test_no_cname_is_not_a_finding():
    claimable, _service, why = takeover.fingerprint("a.example.com", "")
    assert claimable is False
    assert "no CNAME" in why
