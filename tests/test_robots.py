"""robots.txt is a promise to the site owner; get it wrong in either direction and
nobody notices until the block list is either ignored or applied to the whole site."""

from __future__ import annotations

from lowhunt.crawl import Robots


def test_a_missing_file_blocks_nothing() -> None:
    robots = Robots.parse("")
    assert robots.blocked("/anything") is False


def test_an_empty_disallow_value_blocks_nothing() -> None:
    # "Disallow:" with no value means "allow everything" per RFC 9309.
    robots = Robots.parse("User-agent: *\nDisallow:\n")
    assert robots.disallow == ()
    assert robots.blocked("/admin") is False


def test_the_longest_matching_rule_wins() -> None:
    robots = Robots.parse(
        "User-agent: *\nDisallow: /private\nAllow: /private/public\n")
    assert robots.blocked("/private/secret") is True
    assert robots.blocked("/private/public/page") is False


def test_a_root_disallow_blocks_everything_but_still_allows_robots_txt() -> None:
    robots = Robots.parse("User-agent: *\nDisallow: /\n")
    assert robots.blocked("/anything") is True
    assert robots.blocked("/robots.txt") is False


def test_comments_and_blank_lines_are_ignored() -> None:
    robots = Robots.parse(
        "# top\n\nUser-agent: *   # everyone\nDisallow: /a  # block a\n")
    assert robots.disallow == ("/a",)


def test_rules_for_another_agent_are_not_ours() -> None:
    robots = Robots.parse(
        "User-agent: BadBot\nDisallow: /\n\nUser-agent: *\nDisallow: /only-me\n")
    assert robots.blocked("/") is False
    assert robots.blocked("/only-me") is True


def test_our_own_name_is_honoured() -> None:
    robots = Robots.parse("User-agent: lowhunt\nDisallow: /nope\n")
    assert robots.blocked("/nope") is True


def test_sitemaps_and_crawl_delay_are_read() -> None:
    robots = Robots.parse(
        "Sitemap: https://h/sitemap.xml\nSitemap: https://h/news.xml\n"
        "Crawl-delay: 2.5\n")
    assert robots.sitemaps == ("https://h/sitemap.xml", "https://h/news.xml")
    assert robots.crawl_delay == 2.5


def test_a_broken_crawl_delay_is_zero_not_an_exception() -> None:
    assert Robots.parse("Crawl-delay: soon\n").crawl_delay == 0.0


def test_a_wildcard_pattern_is_treated_literally_not_as_regex() -> None:
    # RFC 9309 supports * and $; this parser does not, and it must not pretend to:
    # treating "*" as a regex would silently block paths nobody asked to block.
    robots = Robots.parse("User-agent: *\nDisallow: /*.pdf$\n")
    assert robots.blocked("/hidden.pdf") is False
    assert robots.blocked("/*.pdf$") is True


def test_a_second_group_does_not_inherit_the_first_group_s_agents() -> None:
    # "User-agent: *" then rules, then "User-agent: BadBot" then rules: the second
    # group's rules are for BadBot and must not be applied to us. Before the group
    # reset this returned True for /b.
    robots = Robots.parse(
        "User-agent: *\nDisallow: /a\n\nUser-agent: BadBot\nDisallow: /b\n")
    assert robots.blocked("/a") is True
    assert robots.blocked("/b") is False


def test_consecutive_user_agent_lines_share_one_group() -> None:
    robots = Robots.parse(
        "User-agent: BadBot\nUser-agent: lowhunt\nDisallow: /shared\n")
    assert robots.blocked("/shared") is True
