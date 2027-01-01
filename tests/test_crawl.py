"""HTML extraction, form parsing, and robots handling."""

from __future__ import annotations

from lowhunt.crawl import Robots, parse_page

HTML = """
<!doctype html>
<html>
<head>
  <base href="https://example.com/app/">
  <link rel="stylesheet" href="style.css">
  <script src="/static/app.js"></script>
  <script>
    const API = "/api/v1/users";
    fetch("https://api.example.com/data");
  </script>
</head>
<body>
  <!-- TODO: remove debug endpoint before launch -->
  <a href="/page2">two</a>
  <a href="https://other.com/x">out</a>
  <a href="javascript:void(0)">no</a>
  <a href="#skip">frag</a>
  <form action="/login" method="POST">
    <input name="username" type="text">
    <input name="password" type="password">
    <input type="submit" value="go">
    <textarea name="note"></textarea>
  </form>
  <img src="/img/logo.png">
</body>
</html>
"""


def test_parse_page_extracts_links():
    page = parse_page(HTML, "https://example.com/")
    # root-relative refs ignore <base href>
    assert "https://example.com/page2" in page.links
    assert "https://other.com/x" in page.links
    assert not any(link.startswith("javascript:") for link in page.links)


def test_base_href_governs_relative_links():
    html = '<base href="/app/"><a href="next">n</a>'
    page = parse_page(html, "https://example.com/")
    assert "https://example.com/app/next" in page.links


def test_base_href_applies_even_when_declared_late():
    # the <base> tag appears after the reference it governs
    html = '<a href="next">n</a><base href="https://cdn.example.com/x/">'
    page = parse_page(html, "https://example.com/")
    assert "https://cdn.example.com/x/next" in page.links


def test_parse_page_extracts_scripts():
    page = parse_page(HTML, "https://example.com/")
    assert any("app.js" in s for s in page.scripts)


def test_parse_page_extracts_comments():
    page = parse_page(HTML, "https://example.com/")
    assert any("TODO" in c for c in page.comments)


def test_parse_page_extracts_inline_js():
    page = parse_page(HTML, "https://example.com/")
    joined = " ".join(page.inline_js)
    assert "/api/v1/users" in joined


def test_parse_page_mines_endpoints_from_inline_js():
    page = parse_page(HTML, "https://example.com/")
    # API-ish paths inside inline JS become crawl candidates
    assert any(link.endswith("/api/v1/users") for link in page.links)


def test_parse_page_builds_forms():
    page = parse_page(HTML, "https://example.com/")
    assert len(page.forms) == 1
    form = page.forms[0]
    assert form.method == "post"
    assert form.action == "https://example.com/login"
    assert form.parameter_names == ("username", "password", "note")


def test_parse_page_strips_tracking_params():
    page = parse_page('<a href="/x?utm_source=news">x</a>', "https://example.com/")
    assert all("utm_source" not in link for link in page.links)


def test_parse_page_survives_malformed_markup():
    page = parse_page("<div><span><a href=/broken>text", "https://example.com/")
    assert isinstance(page.links, list)


def test_parse_page_handles_meta_refresh():
    page = parse_page(
        '<meta http-equiv="refresh" content="0; url=/next">', "https://example.com/"
    )
    assert "https://example.com/next" in page.links


# --------------------------------------------------------------------------- #
# robots.txt
# --------------------------------------------------------------------------- #

ROBOTS = """
User-agent: *
Disallow: /admin
Disallow: /backup
Allow: /admin/public
Sitemap: https://example.com/sitemap.xml
Crawl-delay: 2
"""


def test_robots_parse():
    robots = Robots.parse(ROBOTS)
    assert "/admin" in robots.disallow
    assert "/backup" in robots.disallow
    assert robots.sitemaps == ("https://example.com/sitemap.xml",)
    assert robots.crawl_delay == 2.0


def test_robots_blocked_respects_longest_match():
    robots = Robots.parse(ROBOTS)
    assert robots.blocked("/admin/users")
    assert robots.blocked("/backup/db.sql")
    assert not robots.blocked("/admin/public/index.html")
    assert not robots.blocked("/home")


def test_robots_empty_allows_everything():
    robots = Robots.parse("")
    assert not robots.blocked("/anything")


def test_robots_wildcard_user_agent_applies():
    robots = Robots.parse("User-agent: *\nDisallow: /private")
    assert robots.blocked("/private/x")


def test_robots_ignores_other_agents():
    robots = Robots.parse("User-agent: Googlebot\nDisallow: /only-google")
    assert not robots.blocked("/only-google")
