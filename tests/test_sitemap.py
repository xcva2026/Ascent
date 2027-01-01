"""Sitemaps: pages written down but never linked, and the date filter that
makes an incremental scan possible."""

from __future__ import annotations

import gzip
from datetime import datetime, timedelta, timezone

from conftest import FakeTransport, make_snapshot, run

from lowhunt import sitemap
from lowhunt.config import ScanConfig
from lowhunt.crawl import Spider
from lowhunt.models import Target
from lowhunt.scope import Scope

URLSET = ('<?xml version="1.0" encoding="UTF-8"?>'
          '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
          '<url><loc>https://e.com/new</loc><lastmod>2026-12-11</lastmod></url>'
          '<url><loc>https://e.com/old</loc><lastmod>2020-01-01</lastmod></url>'
          '<url><loc>https://e.com/undated</loc></url>'
          "</urlset>")

INDEX = ("<sitemapindex>"
         "<sitemap><loc>https://e.com/one.xml</loc></sitemap>"
         "<sitemap><loc>https://e.com/two.xml</loc></sitemap>"
         "</sitemapindex>")


def test_a_urlset_is_read_with_its_dates() -> None:
    parsed = sitemap.parse(URLSET)
    assert [url for url, _ in parsed.urls] == [
        "https://e.com/new", "https://e.com/old", "https://e.com/undated"]
    assert parsed.urls[0][1] == "2026-12-11"
    assert parsed.urls[2][1] == ""
    assert parsed.sitemaps == []


def test_a_sitemap_index_lists_more_sitemaps() -> None:
    parsed = sitemap.parse(INDEX)
    assert parsed.sitemaps == ["https://e.com/one.xml", "https://e.com/two.xml"]
    assert parsed.urls == []


def test_a_gzipped_body_is_decompressed() -> None:
    raw = gzip.compress(URLSET.encode("utf-8"))
    assert "https://e.com/new" in sitemap.decode(raw)


def test_malformed_input_yields_nothing_rather_than_raising() -> None:
    assert sitemap.parse("").empty
    assert sitemap.parse("<html>not a sitemap</html>").empty
    assert sitemap.parse("<urlset><url>broken").empty


def test_the_date_filter_keeps_undated_entries() -> None:
    now = datetime(2026, 12, 12, tzinfo=timezone.utc)
    kept = sitemap.recent(sitemap.parse(URLSET).urls, 7, now=now)
    urls = [url for url, _ in kept]
    assert "https://e.com/new" in urls
    assert "https://e.com/undated" in urls        # no date is not an old date
    assert "https://e.com/old" not in urls


def test_zero_days_means_no_filter_at_all() -> None:
    pairs = sitemap.parse(URLSET).urls
    assert sitemap.recent(pairs, 0) == pairs


def test_the_window_is_measured_from_now_not_from_the_newest_entry() -> None:
    now = datetime(2026, 12, 12, tzinfo=timezone.utc)
    pairs = [("https://e.com/x", (now - timedelta(days=3)).date().isoformat())]
    assert len(sitemap.recent(pairs, 7, now=now)) == 1
    assert sitemap.recent(pairs, 1, now=now) == []


def test_urls_are_deduplicated_filtered_and_capped() -> None:
    target = Target.parse("https://e.com")
    scope = Scope.from_target(target)
    pairs = [("https://e.com/a", ""), ("https://e.com/a", ""),
             ("https://elsewhere.example/b", ""), ("https://e.com/c", "")]
    assert sitemap.urls(pairs, scope, 10) == ["https://e.com/a", "https://e.com/c"]
    assert sitemap.urls(pairs, scope, 1) == ["https://e.com/a"]


# -- the crawl --------------------------------------------------------------- #


def build(pages: dict, config: ScanConfig | None = None):
    def handler(url, kwargs):
        body = pages.get(url, "<html><body>page</body></html>")
        headers = {"Content-Type": "text/html; charset=utf-8"}
        if url.endswith(".xml"):
            headers = {"Content-Type": "application/xml"}
        if url.endswith("/robots.txt"):
            headers = {"Content-Type": "text/plain"}
        return make_snapshot(url=url, body=body, headers=headers)

    target = Target.parse("https://e.com")
    conf = config or ScanConfig(targets=[target.url], rate=0, max_pages=10)
    spider = Spider(conf, FakeTransport(handler), Scope.from_target(target),
                    seed_urls=[target.root])

    async def collect():
        return [obs.url async for obs in spider.crawl()]

    return spider, run(collect())


def test_a_sitemap_url_is_crawled_even_though_nothing_links_to_it() -> None:
    pages = {
        "https://e.com/robots.txt": "Sitemap: https://e.com/sitemap.xml",
        "https://e.com/sitemap.xml": URLSET,
        "https://e.com/": "<html><body>home</body></html>",
    }
    spider, urls = build(pages)
    assert "https://e.com/undated" in urls or "https://e.com/new" in urls
    assert spider.stats.sitemaps >= 1


def test_a_nested_index_is_followed_once() -> None:
    pages = {
        "https://e.com/robots.txt": "Sitemap: https://e.com/index.xml",
        "https://e.com/index.xml": INDEX,
        "https://e.com/one.xml": URLSET,
        "https://e.com/two.xml": COUNTED,
        "https://e.com/": "<html><body>home</body></html>",
    }
    spider, urls = build(pages)
    assert spider.stats.sitemaps == 3
    assert any("from-two" in url for url in urls)


def test_the_incremental_window_narrows_the_crawl() -> None:
    pages = {
        "https://e.com/robots.txt": "Sitemap: https://e.com/sitemap.xml",
        "https://e.com/sitemap.xml": URLSET,
        "https://e.com/": "<html><body>home</body></html>",
    }
    config = ScanConfig(targets=["https://e.com"], rate=0, max_pages=10,
                        sitemap_since_days=7)
    _, urls = build(pages, config)
    assert "https://e.com/old" not in urls


def test_sitemap_reading_can_be_switched_off() -> None:
    pages = {
        "https://e.com/robots.txt": "Sitemap: https://e.com/sitemap.xml",
        "https://e.com/sitemap.xml": URLSET,
        "https://e.com/": "<html><body>home</body></html>",
    }
    config = ScanConfig(targets=["https://e.com"], rate=0, max_pages=10,
                        sitemap_urls=0)
    spider, urls = build(pages, config)
    assert spider.stats.sitemaps == 0
    assert urls == ["https://e.com/"]


COUNTED = ("<urlset><url><loc>https://e.com/from-two</loc></url></urlset>")
