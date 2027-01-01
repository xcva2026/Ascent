"""Localisation for reports and the console.

Design rules, learned the hard way:

* a finding's *identity* is its check id; its title is a label. Titles follow the
  selected language, ids never do.
* evidence and remediation stay in their original language - the first is what a
  reviewer compares, the second is what gets pasted into a ticket next to a CWE
  reference.
* unsupported languages fall back to English instead of mangling text.

Supported today: en, zh, ja. Adding a locale means adding one dictionary; the
gate test (`test_every_check_has_a_chinese_title`) is per-locale and will tell
you exactly which ids are missing.
"""

from __future__ import annotations


import json
import pathlib

_LOCALES = pathlib.Path(__file__).resolve().parent.parent / "locales"


def _load(lang: str) -> dict:
    # locale tables live in locales/<lang>.json; this module only loads them
    path = _LOCALES / (lang + ".json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError("locale file %s is unreadable: %s" % (path, exc))

LANGUAGES = ("en", "zh", "ja")

_LANG = "en"


def set_language(value: str) -> None:
    global _LANG
    text = str(value or "en").lower()
    for name in LANGUAGES:
        if text.startswith(name):
            _LANG = name
            return
    if text.startswith("zh"):
        _LANG = "zh"
        return
    _LANG = "en"


def language() -> str:
    return _LANG


def is_chinese() -> bool:
    return _LANG == "zh"


def is_japanese() -> bool:
    return _LANG == "ja"


def available() -> tuple[str, ...]:
    return LANGUAGES


# --------------------------------------------------------------------------- #
# severity / confidence
# --------------------------------------------------------------------------- #

SEVERITY_LABELS: dict[str, dict[str, str]] = {
    "en": {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"},
    "zh": {"CRITICAL": "严重", "HIGH": "高危", "MEDIUM": "中危", "LOW": "低危", "INFO": "提示"},
    "ja": {"CRITICAL": "重大", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "INFO": "情報"},
}

CONFIDENCE_LABELS: dict[str, dict[str, str]] = {
    "en": {"CONFIRMED": "Confirmed", "FIRM": "Firm", "TENTATIVE": "Tentative"},
    "zh": {"CONFIRMED": "已确认", "FIRM": "较可信", "TENTATIVE": "待核实"},
    "ja": {"CONFIRMED": "確認済み", "FIRM": "ほぼ確実", "TENTATIVE": "要確認"},
}


def severity_label(name: str) -> str:
    return SEVERITY_LABELS.get(_LANG, SEVERITY_LABELS["en"]).get(name.upper(), name.capitalize())


def confidence_label(name: str) -> str:
    return CONFIDENCE_LABELS.get(_LANG, CONFIDENCE_LABELS["en"]).get(name.upper(), name.capitalize())


# --------------------------------------------------------------------------- #
# UI strings used by the console / markdown reporters
# --------------------------------------------------------------------------- #

UI: dict[str, dict[str, str]] = {name: _load(name)["ui"] for name in ("en", "zh", "ja")}


def t(key: str, fallback: str = "") -> str:
    """UI string for the current locale; falls back to English, then to the key."""
    table = UI.get(_LANG, {})
    if key in table:
        return table[key]
    return UI["en"].get(key, fallback or key)


# --------------------------------------------------------------------------- #
# check titles
# --------------------------------------------------------------------------- #

CHECKS_ZH: dict[str, str] = _load("zh")["checks"]

CHECKS_JA: dict[str, str] = _load("ja")["checks"]

_TITLES = {"zh": CHECKS_ZH, "ja": CHECKS_JA}


def _fill_catalogue_titles() -> None:
    """Titles for the generated console rows, derived from their own data.

    The catalogue is regenerated whenever the upstream templates change, so its
    ids cannot be hand-translated: a title per row would be stale within a week.
    The wording is the same the catalogue itself uses ("<product> 指纹页面可访问"),
    which is honest about what the row proves - reachability, not authentication.
    Hand-written entries win, hence setdefault.
    """
    try:
        from lowhunt.exposure_catalog import CONSOLES
    except Exception:  # noqa: S110 - titles are cosmetic; never break an import
        return
    level = {"HIGH": "高危", "MEDIUM": "中危", "LOW": "低危", "INFO": "提示"}
    for row in CONSOLES:
        grade = level.get(str(row.severity).upper(), "提示")
        if row.severity_source == "tech-detect":
            # A fingerprint row says "this page looks like X", not "X has a console
            # hanging open". Sharing the exposure wording made a Cloudflare detection
            # read as an exposed console.
            CHECKS_ZH.setdefault(row.id, f"检测到 {row.product}（指纹，仅信息）")
        else:
            CHECKS_ZH.setdefault(
                row.id, f"{row.product} 指纹页面可访问（{grade}，未验证是否绕过认证）"
            )
        if row.severity_source == "tech-detect":
            CHECKS_JA.setdefault(row.id, f"{row.product} を検出（フィンガープリント）")
        else:
            CHECKS_JA.setdefault(row.id, f"{row.product} のページが到達可能（未認証確認なし）")
    # A regenerated catalogue renumbers its rows, so titles for rows that no
    # longer exist would linger as stale ids. Only generated ids are pruned:
    # hand-written check titles never start with LH-NUC-.
    known = {row.id for row in CONSOLES}
    for table in (CHECKS_ZH, CHECKS_JA):
        for key in [k for k in table if k.startswith("LH-NUC-") and k not in known]:
            del table[key]


_fill_catalogue_titles()


def check_title(check_id: str, fallback: str) -> str:
    table = _TITLES.get(_LANG)
    if not table:
        return fallback
    return table.get(check_id, fallback)


def missing_titles(lang: str, ids) -> list[str]:
    """Ids without a title in the given language (used by the gate test)."""
    table = _TITLES.get(lang, {})
    return [check_id for check_id in ids if check_id not in table]


__all__ = [
    "CHECKS_JA",
    "CHECKS_ZH",
    "CONFIDENCE_LABELS",
    "LANGUAGES",
    "SEVERITY_LABELS",
    "UI",
    "available",
    "check_title",
    "confidence_label",
    "is_chinese",
    "is_japanese",
    "language",
    "missing_titles",
    "set_language",
    "severity_label",
    "t",
]
