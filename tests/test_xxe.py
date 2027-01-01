"""XXE is a callback, so the detector has to say exactly when one happened."""

from __future__ import annotations

from lowhunt import xxe


def test_payloads_carry_the_callback_and_a_doctype():
    payloads = xxe.payloads("http://127.0.0.1:9/tok")
    assert len(payloads) == 2
    for payload in payloads:
        assert "DOCTYPE" in payload.body
        assert "SYSTEM" in payload.body
        assert "http://127.0.0.1:9/tok" in payload.body
        assert payload.callback == "http://127.0.0.1:9/tok"


def test_no_callback_means_no_payloads():
    assert xxe.payloads("") == ()


def test_a_hit_must_carry_the_token():
    assert xxe.callback_seen(["/tok123"], "tok123") is True
    assert xxe.callback_seen(["/other"], "tok123") is False
    assert xxe.callback_seen([], "tok123") is False
    assert xxe.callback_seen(["/tok123"], "") is False


def test_verdict_explains_both_outcomes():
    proven, why = xxe.verdict(["/tok123"], "tok123")
    assert proven is True and "listener received" in why
    proven, why = xxe.verdict([], "tok123")
    assert proven is False and "no callback" in why


def test_the_attribute_payload_is_a_second_shape_not_a_copy():
    entity, attribute = xxe.payloads("http://x/y")
    assert entity.body != attribute.body
    assert "attr=" in attribute.body


def test_the_check_is_registered_and_silent_without_aggressive():
    """LH-XXE-001 only sends an XML body with --aggressive; otherwise it is a no-op."""
    from conftest import FakeTransport, run
    from lowhunt.checks.base import CheckContext
    from lowhunt.checks.xxe import XmlExternalEntityCheck
    from lowhunt.config import ScanConfig
    from lowhunt.models import Target
    from lowhunt.scope import Scope

    check = XmlExternalEntityCheck()
    assert check.meta.id == "LH-XXE-001"

    target = Target.parse("https://example.com/")
    config = ScanConfig(targets=[target.url], rate=0, aggressive=False)
    ctx = CheckContext(config, FakeTransport(lambda url, kw: None), target,
                       Scope.from_target(target))
    assert run(check.run(ctx, target)) == []