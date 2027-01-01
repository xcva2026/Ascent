"""High severity checks: SQLi, LFI, SSTI, SSRF, CRLF, git, dumps.

Each case is one of the two shapes that matter: a response that proves the bug,
and a decoy that must stay silent. The decoys are the point - these are HIGH
findings, and a false positive here costs more trust than a missed one.
"""

from __future__ import annotations

import urllib.parse
import urllib.request

from conftest import FakeTransport, make_observation, make_snapshot, run

from lowhunt.checks.base import CheckContext
from lowhunt.checks.crlf import HeaderInjectionCheck
from lowhunt.checks.dumps import DatabaseDumpExposureCheck
from lowhunt.checks.lfi import PathTraversalCheck
from lowhunt.checks.sourceexposure import GitRepositoryExposureCheck
from lowhunt.checks.sqli import SqlInjectionCheck
from lowhunt.checks.ssrf import ServerSideRequestForgeryCheck
from lowhunt.checks.ssti import TemplateInjectionCheck
from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.scope import Scope

CLEAN_PAGE = "<html><body><h1>Products</h1><p>Widget 1</p></body></html>"


def context(target: str = "https://example.com/", transport=None) -> CheckContext:
    parsed = Target.parse(target)
    return CheckContext(
        ScanConfig(targets=[target], rate=0), transport, parsed, Scope.from_target(parsed)
    )


def observation(url: str, body: str = CLEAN_PAGE) -> object:
    return make_observation(url=url, body=body)


class Router:
    """URL-substring -> snapshot, with an optional hook for each call."""

    def __init__(self, routes, default: str = CLEAN_PAGE) -> None:
        self.routes = routes
        self.default = default
        self.urls: list[str] = []

    #: every probe response must look like text, or baseline_text() skips it - which
    #: is the same trap a real target sets when it serves HTML as octet-stream
    TEXT = {"content-type": "text/plain; charset=utf-8"}

    def __call__(self, url: str, kwargs: dict):
        self.urls.append(url)
        for needle, handler in self.routes:
            if needle in url:
                if callable(handler):
                    return handler(url, kwargs)
                return make_snapshot(url=url, body=handler, headers=self.TEXT)
        return make_snapshot(url=url, body=self.default, headers=self.TEXT)


# --------------------------------------------------------------------------- #
# SQL injection
# --------------------------------------------------------------------------- #


def test_error_based_sqli_is_high_and_confirmed():
    router = Router([
        ("%27", "<pre>sqlite3.OperationalError: near \"1'\": syntax error</pre>"),
    ])
    ctx = context("https://example.com/product?id=1", FakeTransport(router))
    findings = run(SqlInjectionCheck().run(ctx, observation("https://example.com/product?id=1")))
    assert len(findings) == 1
    assert findings[0].severity.name == "HIGH"
    assert findings[0].confidence.name == "CONFIRMED"


def test_clean_page_produces_no_sqli():
    router = Router([])
    ctx = context("https://example.com/product?id=1", FakeTransport(router))
    assert run(SqlInjectionCheck().run(ctx, observation("https://example.com/product?id=1"))) == []


def test_a_page_that_always_shows_the_error_is_not_a_finding():
    """The baseline already contains the signature, so the probe proves nothing."""
    noisy = "<pre>sqlite3.OperationalError: near ...</pre>"
    ctx = context("https://example.com/product?id=1", FakeTransport(Router([])))
    assert run(SqlInjectionCheck().run(ctx, observation("https://example.com/p?id=1", noisy))) == []


def test_boolean_sqli_needs_agreement_and_divergence():
    def handler(url: str, kwargs: dict):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        value = (query.get("id") or [""])[0]
        if "'1'='1" in value:
            return make_snapshot(url=url, body=CLEAN_PAGE, headers=Router.TEXT)
        if "'1'='2" in value:
            return make_snapshot(url=url, body="<html><body>No products match</body></html>",
                                 headers=Router.TEXT)
        return make_snapshot(url=url, body=CLEAN_PAGE, headers=Router.TEXT)

    ctx = context("https://example.com/product?id=1", FakeTransport(handler))
    findings = run(SqlInjectionCheck().run(ctx, observation("https://example.com/product?id=1")))
    assert findings and findings[0].confidence.name == "FIRM"
    assert "boolean" in findings[0].title


# --------------------------------------------------------------------------- #
# LFI
# --------------------------------------------------------------------------- #


def test_traversal_reads_passwd_as_high():
    router = Router([("..", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/sbin/nologin\n")])
    url = "https://example.com/download?file=report.pdf"
    ctx = context(url, FakeTransport(router))
    findings = run(PathTraversalCheck().run(ctx, observation(url)))
    assert findings and findings[0].severity.name == "HIGH"


def test_page_about_passwd_is_not_lfi():
    tutorial = "root:x:0:0:root:/root:/bin/bash is the first line of /etc/passwd"
    url = "https://example.com/download?file=report.pdf"
    ctx = context(url, FakeTransport(Router([("..", tutorial)])))
    assert run(PathTraversalCheck().run(ctx, observation(url, tutorial))) == []


# --------------------------------------------------------------------------- #
# SSTI
# --------------------------------------------------------------------------- #


def test_template_arithmetic_is_evaluated():
    def handler(url: str, kwargs: dict):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        value = (query.get("name") or [""])[0]
        token = value.split("{{")[0]
        return make_snapshot(url=url, body="<h1>Hello " + token + "49</h1>",
                             headers=Router.TEXT)

    ctx = context("https://example.com/hello?name=world", FakeTransport(handler))
    findings = run(TemplateInjectionCheck().run(ctx, observation("https://example.com/hello?name=world")))
    assert findings and findings[0].severity.name == "HIGH"
    assert findings[0].confidence.name == "CONFIRMED"


def test_literal_echo_without_evaluation_is_silent():
    ctx = context("https://example.com/hello?name=world",
                  FakeTransport(lambda url, kw: make_snapshot(
                      url=url, body="<h1>Hello world</h1>", headers=Router.TEXT)))
    assert run(TemplateInjectionCheck().run(ctx, observation("https://example.com/hello?name=world"))) == []


# --------------------------------------------------------------------------- #
# SSRF
# --------------------------------------------------------------------------- #


def test_loopback_callback_proves_ssrf():
    def handler(url: str, kwargs: dict):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        target = (query.get("url") or [""])[0]
        if target.startswith("http://127.0.0.1"):
            # the "server" fetches what it was asked for - that is the vulnerability
            urllib.request.urlopen(target, timeout=3).read()  # noqa: S310
            return make_snapshot(url=url, body="lowhunt-ssrf-ok", headers=Router.TEXT)
        return make_snapshot(url=url, body="logo", headers=Router.TEXT)

    ctx = context("https://example.com/fetch?url=/assets/logo.png", FakeTransport(handler))
    findings = run(ServerSideRequestForgeryCheck().run(
        ctx, observation("https://example.com/fetch?url=/assets/logo.png")))
    assert findings and findings[0].severity.name == "HIGH"
    assert findings[0].confidence.name == "CONFIRMED"


def test_ssrf_ignores_parameters_that_are_not_urls():
    url = "https://example.com/search?q=hello"
    ctx = context(url, FakeTransport(Router([])))
    assert run(ServerSideRequestForgeryCheck().run(ctx, observation(url))) == []


# --------------------------------------------------------------------------- #
# CRLF
# --------------------------------------------------------------------------- #


def test_header_injection_is_medium():
    def handler(url: str, kwargs: dict):
        token = urllib.parse.unquote(url.split("X-Lowhunt-Probe:%20")[1].split("&")[0])
        return make_snapshot(url=url, headers={"x-lowhunt-probe": token})

    ctx = context("https://example.com/go?next=/home", FakeTransport(handler))
    findings = run(HeaderInjectionCheck().run(ctx, observation("https://example.com/go?next=/home")))
    assert findings and findings[0].severity.name == "MEDIUM"


def test_body_reflection_is_not_header_injection():
    def handler(url: str, kwargs: dict):
        token = urllib.parse.unquote(url.split("X-Lowhunt-Probe:%20")[1].split("&")[0])
        return make_snapshot(url=url, headers=Router.TEXT,
                             body="<p>next=X-Lowhunt-Probe: " + token + "</p>")

    ctx = context("https://example.com/go?next=/home", FakeTransport(handler))
    assert run(HeaderInjectionCheck().run(ctx, observation("https://example.com/go?next=/home"))) == []


# --------------------------------------------------------------------------- #
# git + dumps
# --------------------------------------------------------------------------- #


def test_git_repository_with_two_markers_is_high():
    router = Router([
        (".git/HEAD", "ref: refs/heads/main\n"),
        (".git/config", "[core]\n\trepositoryformatversion = 0\n"),
        (".git/logs/HEAD", "0000 commit (initial): init\n"),
    ])
    ctx = context("https://example.com/", FakeTransport(router))
    findings = run(GitRepositoryExposureCheck().run(ctx, Target.parse("https://example.com/")))
    assert findings and findings[0].severity.name == "HIGH"


def test_git_single_marker_is_medium():
    router = Router([
        (".git/HEAD", "ref: refs/heads/main\n"),
        (".git/config", "<html>not found</html>"),
    ])
    ctx = context("https://example.com/", FakeTransport(router))
    findings = run(GitRepositoryExposureCheck().run(ctx, Target.parse("https://example.com/")))
    assert findings and findings[0].severity.name == "MEDIUM"


def test_no_git_files_means_no_finding():
    ctx = context("https://example.com/", FakeTransport(Router([])))
    assert run(GitRepositoryExposureCheck().run(ctx, Target.parse("https://example.com/"))) == []


def test_dump_with_structure_is_high():
    dump = "-- MySQL dump 10.13\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);"
    ctx = context("https://example.com/", FakeTransport(Router([("backup.sql", dump)])))
    findings = run(DatabaseDumpExposureCheck().run(ctx, Target.parse("https://example.com/")))
    assert findings and findings[0].severity.name == "HIGH"


def test_file_named_backup_that_is_html_is_not_a_dump():
    ctx = context("https://example.com/", FakeTransport(Router([("backup.sql", "<html>login</html>")])))
    assert run(DatabaseDumpExposureCheck().run(ctx, Target.parse("https://example.com/"))) == []
