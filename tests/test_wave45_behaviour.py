"""Behaviour tests for the checks that only had contract-level coverage.

Each case is a pair: the shape that must fire, and the near-identical shape that
must stay silent. The negative half is the point - every one of these checks has
been wrong in the direction of firing too much at some stage.
"""

from __future__ import annotations

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.ssrf import CloudMetadataCheck
from lowhunt.checks.wave4 import (
    ExpiredSecurityTxtCheck,
    FramePolicyConflictCheck,
    PreflightAnyHeaderCheck,
    StyleUnsafeInlineCheck,
)
from lowhunt.checks.wave5 import (
    DeserializationFingerprintCheck,
    SmugglingShapeCheck,
    UploadSurfaceCheck,
)
from lowhunt.config import ScanConfig
from lowhunt.models import Field, Form, Target
from lowhunt.scope import Scope

TEXT = {"content-type": "text/html; charset=utf-8"}


def context(handler=None, url: str = "https://example.com/") -> CheckContext:
    target = Target.parse(url)
    transport = FakeTransport(handler or (lambda u, kw: make_snapshot(url=u, body="<html></html>")))
    config = ScanConfig(targets=[target.url], rate=0)
    return CheckContext(config, transport, target, Scope.from_target(target))


def obs(url: str = "https://example.com/", body: str = "<html><body>x</body></html>", **extra):
    headers = dict(TEXT)
    headers.update(extra.pop("headers", {}))
    return make_observation(url=url, body=body, headers=headers, **extra)


# --------------------------------------------------------------------------- #
# LH-HDR-022 · CSP allows inline styles
# --------------------------------------------------------------------------- #
def test_inline_style_csp_is_reported():
    out = run(StyleUnsafeInlineCheck().run(
        context(), obs(headers={**TEXT, "content-security-policy": "style-src 'self' 'unsafe-inline'"})))
    assert out and out[0].check_id == "LH-HDR-022"


def test_hash_based_style_csp_is_silent():
    out = run(StyleUnsafeInlineCheck().run(
        context(), obs(headers={**TEXT, "content-security-policy": "style-src 'self' 'sha256-abc'"})))
    assert out == []


# --------------------------------------------------------------------------- #
# LH-HDR-023 · X-Frame-Options vs frame-ancestors
# --------------------------------------------------------------------------- #
def test_conflicting_frame_policy_is_reported():
    out = run(FramePolicyConflictCheck().run(
        context(),
        obs(headers={**TEXT, "x-frame-options": "DENY",
                     "content-security-policy": "frame-ancestors *"}),
    ))
    assert out and "DENY" in out[0].summary


def test_agreeing_frame_policy_is_silent():
    out = run(FramePolicyConflictCheck().run(
        context(),
        obs(headers={**TEXT, "x-frame-options": "DENY",
                     "content-security-policy": "frame-ancestors 'none'"}),
    ))
    assert out == []


# --------------------------------------------------------------------------- #
# LH-COR-006 · preflight allows any header with credentials
# --------------------------------------------------------------------------- #
def test_wildcard_headers_with_credentials_is_reported():
    out = run(PreflightAnyHeaderCheck().run(
        context(),
        obs(headers={**TEXT, "access-control-allow-headers": "*",
                     "access-control-allow-credentials": "true"}),
    ))
    assert out and out[0].check_id == "LH-COR-006"


def test_named_headers_with_credentials_is_silent():
    out = run(PreflightAnyHeaderCheck().run(
        context(),
        obs(headers={**TEXT, "access-control-allow-headers": "Authorization, Content-Type",
                     "access-control-allow-credentials": "true"}),
    ))
    assert out == []


# --------------------------------------------------------------------------- #
# LH-INF-018 · security.txt expired
# --------------------------------------------------------------------------- #
def _security_txt(expires: str) -> object:
    def handler(url: str, kwargs):
        body = "Contact: mailto:security@example.com\nExpires: " + expires + "\n"
        return make_snapshot(url=url, body=body, headers={"content-type": "text/plain"})

    return handler


def test_expired_security_txt_is_reported():
    ctx = context(_security_txt("2020-01-01T00:00:00Z"))
    out = run(ExpiredSecurityTxtCheck().run(ctx, ctx.target))
    assert out and out[0].check_id == "LH-INF-018"


def test_future_security_txt_is_silent():
    ctx = context(_security_txt("2099-01-01T00:00:00Z"))
    assert run(ExpiredSecurityTxtCheck().run(ctx, ctx.target)) == []


# --------------------------------------------------------------------------- #
# LH-DES-001 · serialised object marker
# --------------------------------------------------------------------------- #
def test_java_serialized_marker_is_reported():
    body = "<html><pre>rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAAAAAAAAAAB</pre></html>"
    out = run(DeserializationFingerprintCheck().run(context(), obs(body=body)))
    assert out and "Java" in out[0].summary


def test_plain_base64_is_silent():
    body = "<html><p>SGVsbG8gd29ybGQsIHRoaXMgaXMganVzdCBiYXNlNjQ=</p></html>"
    assert run(DeserializationFingerprintCheck().run(context(), obs(body=body))) == []


# --------------------------------------------------------------------------- #
# LH-UPL-001 · upload accepts executable types
# --------------------------------------------------------------------------- #
def _upload_observation(accept: str):
    form = Form(action="/upload", method="post",
                fields=(Field(name="file", type="file", accept=accept),))
    observation = obs()
    observation.forms = (form,)
    return observation


def test_executable_accept_is_reported():
    out = run(UploadSurfaceCheck().run(context(), _upload_observation(".php,.jpg")))
    assert out and out[0].check_id == "LH-UPL-001"


def test_image_accept_is_silent():
    assert run(UploadSurfaceCheck().run(context(), _upload_observation("image/png,image/jpeg"))) == []


def test_missing_accept_is_silent():
    """No accept attribute proves nothing - this used to fire on every upload form."""
    assert run(UploadSurfaceCheck().run(context(), _upload_observation(""))) == []


# --------------------------------------------------------------------------- #
# LH-HDR-024 · TE together with CL
# --------------------------------------------------------------------------- #
def test_te_with_cl_is_reported():
    out = run(SmugglingShapeCheck().run(
        context(),
        obs(headers={**TEXT, "transfer-encoding": "chunked", "content-length": "42"}),
    ))
    assert out and out[0].check_id == "LH-HDR-024"


def test_content_length_alone_is_silent():
    out = run(SmugglingShapeCheck().run(context(), obs(headers={**TEXT, "content-length": "42"})))
    assert out == []


# --------------------------------------------------------------------------- #
# LH-SRF-002 · cloud metadata reachable
# --------------------------------------------------------------------------- #
def _metadata_handler(body: str):
    def handler(url: str, kwargs):
        if "169.254.169.254" in url:
            return make_snapshot(url=url, body=body, headers={"content-type": "text/plain"})
        return make_snapshot(url=url, body="logo", headers={"content-type": "text/plain"})

    return handler


def test_metadata_markers_are_reported():
    ctx = context(_metadata_handler("ami-id\ninstance-id\ni-1234"), url="https://example.com/fetch?url=/x")
    out = run(CloudMetadataCheck().run(ctx, obs(url="https://example.com/fetch?url=/x")))
    assert out and out[0].check_id == "LH-SRF-002"


def test_plain_page_is_silent():
    ctx = context(_metadata_handler("logo"), url="https://example.com/fetch?url=/x")
    assert run(CloudMetadataCheck().run(ctx, obs(url="https://example.com/fetch?url=/x"))) == []
