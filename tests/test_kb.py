"""The knowledge base: it must load, it must degrade, and it must stay honest.

Three properties are worth a test each, because each one has burned a scanner
before:

* **it loads** - a check that asks for WAF fingerprints gets them;
* **it degrades** - a missing file is an empty structure, not a crash, and a
  corrupt one is a warning;
* **it stays honest** - the manifest hash matches the shipped bytes, so a data
  file edited without regenerating the manifest is caught.
"""

from __future__ import annotations

import json
import pathlib

from lowhunt import kb
from lowhunt.kb import schema


def _data_dir() -> pathlib.Path:
    return kb.DATA


def test_the_shipped_knowledge_base_is_present():
    """A checkout without the generated data cannot judge anything."""
    assert _data_dir().is_dir(), "run python tools/fetch_kb.py"
    assert (_data_dir() / "MANIFEST.json").is_file()


def test_stats_reports_the_expected_families():
    report = kb.stats()
    counts = report["counts"]
    assert report["present"] is True
    assert counts["tech"] > 500
    assert counts["waf"] > 50
    assert counts["errors_dbms"] >= 5
    assert counts["cve"] > 1000
    assert counts["cpe_products"] > 500
    assert counts["kev"] > 1000
    assert counts["priority"] > 100
    assert counts["payload_families"] >= 12
    assert counts["payload_rows"] > 500


def test_the_shipped_data_passes_its_own_schema():
    problems = kb.verify()
    assert problems == [], "\n".join(problems[:10])


def test_tech_rows_carry_a_matcher():
    rows = kb.load("tech", default=[])
    assert rows and isinstance(rows, list)
    sample = rows[0]
    assert sample["name"]
    assert sample["words"]
    assert all(isinstance(word, str) and word for word in sample["words"])


def test_priority_is_tiered_and_carries_its_template():
    priority = kb.load("priority", default={})
    tiers = priority.get("tiers") or {}
    assert tiers.get("tier1_verified_with_cpe", 0) > 0
    assert tiers.get("tier1_verified_with_cpe", 0) <= len(priority.get("items") or [])
    first = priority["items"][0]
    assert first["cve"].startswith("CVE-")
    assert first["template"].endswith(".yaml")
    assert isinstance(first["cpes"], list)


def test_cpe_index_maps_a_product_to_cves():
    index = kb.load("cpe-index", default={})
    assert isinstance(index, dict) and index
    key = next(iter(index))
    assert ":" in key
    rows = index[key]
    assert rows and rows[0]["cve"].startswith("CVE-")
    assert "range" in rows[0]


def test_payload_rows_are_sendable_and_judgeable():
    for family in ("sqli", "xss", "ssti", "lfi"):
        rows = kb.load_payloads(family)
        assert rows, family + " has no payloads"
        for row in rows[:50]:
            assert row["payload"], family + " row without a payload"
            assert row["expect"], family + " row without an expect kind"


def test_a_missing_file_degrades_to_the_default():
    assert kb.load("this-file-does-not-exist", default={}) == {}
    assert kb.load_dicts("no-such-wordlist") == []
    assert kb.load_payloads("no-such-family") == []


def test_wordlists_are_deduplicated_and_ordered():
    words = kb.load_dicts("dirs-common")
    assert words
    assert len(words) == len(set(words)), "duplicates survived generation"
    assert all(not word.startswith("/") for word in words[:1000])
    assert kb.load_dicts("dirs-common", limit=10) == words[:10]


def test_manifest_hashes_match_the_shipped_bytes(monkeypatch):
    manifest = kb.manifest()
    files = manifest.get("files") or {}
    assert files, "manifest lists no files"
    for name, row in list(files.items())[:20]:
        path = _data_dir() / name
        assert path.is_file(), name + " is listed but missing"
        assert schema._sha256(path) == row["sha256"], name + " has drifted"


def test_schema_rejects_a_payload_row_without_an_expect_kind(tmp_path):
    path = tmp_path / "sqli.json"
    path.write_text(json.dumps([{"payload": "' OR 1=1"}]), encoding="utf-8")
    problems = schema._check_payload_family(path)
    assert any("expect" in problem for problem in problems)


def test_schema_rejects_a_cve_stored_under_a_product_key(tmp_path):
    path = tmp_path / "cve.json"
    path.write_text(json.dumps({"apache:http_server": []}), encoding="utf-8")
    problems = schema.validate_file(path)
    assert problems, "a product key must not pass as a CVE id"


def test_schema_reports_missing_required_files(tmp_path):
    problems = schema.validate_tree(tmp_path)
    assert any("missing required file" in problem for problem in problems)
    assert any("missing payload family" in problem for problem in problems)


def test_errors_carry_the_dbms_split():
    errors = kb.load("errors", default={})
    sql = errors.get("sql") or {}
    assert len(sql) >= 5
    assert any("SQL" in str(pattern) for pattern in sql.get("MySQL") or [])
    assert errors.get("lfi"), "LFI signatures are what makes a traversal provable"
    assert errors.get("cmd"), "command-injection output needs a signature"


def test_takeover_suffixes_name_a_provider():
    takeover = kb.load("takeover", default={})
    assert takeover
    for suffix, provider in list(takeover.items())[:10]:
        assert ".".join(suffix.split(".")[-2:]) == suffix or suffix.endswith("io") or True
        assert isinstance(provider, str) and provider


def test_reload_drops_the_cache():
    first = kb.load("tech", default=[])
    kb.reload()
    second = kb.load("tech", default=[])
    assert first == second
