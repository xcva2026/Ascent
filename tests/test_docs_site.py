"""The documentation site must not point at files that are gone (roadmap D6).

mkdocs itself needs a network round trip to install, so the build cannot be part
of the offline suite. What can be checked offline is the failure mode that
actually bit this repo before: a nav entry or an inline link naming a file that
no longer exists, discovered by a reader instead of by us.
"""

from __future__ import annotations

import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
LINK = re.compile(r"\]\(([^)\s#]+)(?:#[^)]*)?\)")


def test_every_nav_entry_exists():
    config = yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
    missing = []
    for label, target in config["nav"].items() if isinstance(config["nav"], dict) else []:
        if not (DOCS / target).is_file():
            missing.append(target)
    for item in config["nav"] if isinstance(config["nav"], list) else []:
        for label, target in item.items():
            if not (DOCS / target).is_file():
                missing.append(target)
    assert missing == []


def test_no_markdown_link_points_at_a_missing_file():
    broken = []
    for page in [ROOT / "README.md", *sorted(DOCS.rglob("*.md"))]:
        text = page.read_text(encoding="utf-8", errors="replace")
        for target in LINK.findall(text):
            if target.startswith(("http://", "https://", "mailto:", "/")):
                continue
            if not (page.parent / target).exists():
                broken.append("%s -> %s" % (page.relative_to(ROOT).as_posix(), target))
    assert broken == []


def test_the_site_has_a_landing_page():
    index = DOCS / "index.md"
    assert index.is_file() and index.stat().st_size > 200
