"""The check catalogue API must say where a row came from (roadmap C3).

A row imported from a nuclei template and a hand-graded console row are not the
same kind of claim, and the console needs to show that difference instead of
printing one flat list of ids. The API is where that difference has to survive:
the UI can only filter on what it is told.
"""

from __future__ import annotations

import json

from lowhunt.webui.server import Api


def rows() -> dict:
    api = Api("reports")
    status, body, ctype = api.checks()
    assert status == 200 and ctype.startswith("application/json")
    return {row["id"]: row for row in json.loads(body)["checks"]}


def test_a_handwritten_catalogue_row_carries_its_provenance():
    row = rows()["LH-EXP-001"]
    assert row["severity_source"] == "handwritten"
    assert row["signal"] == "data"


def test_an_imported_row_says_it_was_capped_or_a_template():
    imported = [row for key, row in rows().items() if key.startswith("LH-NUC-")]
    assert imported
    assert {row["severity_source"] for row in imported} <= {
        "template", "template-capped", "template-regex",
        "template-single-marker", "tech-detect",
    }
    assert {row["signal"] for row in imported} <= {"data", "marker"}


def test_a_hand_written_check_has_no_invented_provenance():
    row = rows()["LH-HDR-001"]
    assert row["severity_source"] == ""
    assert row["signal"] == ""
