"""Locale tables are data now: the JSON is the source, the module only loads (C5)."""

from __future__ import annotations

import json
import pathlib

from lowhunt import i18n

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_the_module_is_a_loader_not_a_table():
    source = (ROOT / "lowhunt" / "i18n.py").read_text(encoding="utf-8")
    assert "CHECKS_ZH: dict[str, str] = _load" in source
    assert len(source) < 20_000, "a table this size belongs in JSON, not in the module"


def test_every_zh_title_comes_from_the_json_file():
    payload = json.loads((ROOT / "locales" / "zh.json").read_text(encoding="utf-8"))
    assert i18n.CHECKS_ZH == payload["checks"]
    assert len(i18n.CHECKS_ZH) > 8_000


def test_every_ja_title_comes_from_the_json_file():
    payload = json.loads((ROOT / "locales" / "ja.json").read_text(encoding="utf-8"))
    assert i18n.CHECKS_JA == payload["checks"]


def test_the_ui_tables_come_from_the_same_files():
    for lang in ("en", "zh", "ja"):
        payload = json.loads((ROOT / "locales" / (lang + ".json")).read_text(encoding="utf-8"))
        assert i18n.UI[lang] == payload["ui"]
