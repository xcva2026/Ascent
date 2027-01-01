"""The importer must reject rows whose only evidence is markup (A6 postmortem).

Twelve catalogue rows fired on a real bank demo with patterns like "<form
action=". The runtime filter drops them now, but the generator is where the
mistake was made - these tests keep it from being made again.
"""

from __future__ import annotations

import sys
import pathlib

TOOLS = pathlib.Path(__file__).resolve().parent.parent / "tools"
sys.path.insert(0, str(TOOLS))

import fetch_nuclei_catalog as importer  # noqa: E402


def test_markup_only_patterns_are_rejected():
    for pattern in ("<form action=", "<meta http-equiv=", "<select name=",
                    "<form method=", "<td><form method="):
        assert importer.specific_pattern(pattern) is False, pattern


def test_product_and_content_patterns_are_kept():
    for pattern in ("grafana", "<ng-app", "root:.*:0:0:",
                    "generator content=\"WordPress", "Xpress"):
        assert importer.specific_pattern(pattern) is True, pattern


def test_the_generic_vocabulary_is_actually_applied():
    assert "action" in importer._GENERIC_MARKERS
    assert "form" in importer._GENERIC_MARKERS
