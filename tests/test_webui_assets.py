"""Console assets: every visible label resolves, and the selector is wired.

The console is shipped as three static files - no build step, no bundler - so a
missing translation key or a renamed option only shows up when a browser renders
it. These checks read the files the browser reads and fail on the mistakes that
a screenshot caught: raw keys (`scan.auth`, `drawer.copy`) printed in place of
labels, a profile selector that never reached the backend, and layout classes
with no rules behind them.
"""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
STATIC = ROOT / "lowhunt" / "webui" / "static"


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def _locale_tables() -> dict[str, set[str]]:
    """Keys per locale out of i18n.js, parsed as the flat object it is."""
    text = _read("i18n.js")
    body = text[text.index("window.LH_I18N"):text.index("(function ()")]
    tables: dict[str, set[str]] = {}
    for match in re.finditer(r"\b(zh|en|ja):\s*\{(.*?)\n\s*\}", body, re.S):
        tables[match.group(1)] = set(re.findall(r'"([a-zA-Z0-9_.]+)":', match.group(2)))
    return tables


def test_three_locales_are_present_and_non_trivial():
    tables = _locale_tables()
    assert set(tables) == {"zh", "en", "ja"}
    assert all(len(keys) > 100 for keys in tables.values())


def test_every_static_label_has_a_translation_in_every_locale():
    tables = _locale_tables()
    html = _read("index.html")
    used = set(re.findall(r'data-i18n="([^"]+)"', html))
    used |= set(re.findall(r'data-i18n-placeholder="([^"]+)"', html))
    used |= set(re.findall(r'T\("([a-z0-9_.]+)"', _read("app.js")))
    # "results." + severity is built dynamically; the static prefix is not a key
    used = {key for key in used if not key.endswith(".")}
    for locale, keys in tables.items():
        missing = sorted(used - keys)
        assert not missing, f"{locale} is missing label(s): {missing}"


def test_advanced_panel_labels_are_translated():
    """The login block under 高级参数 used to print `scan.auth` and friends."""
    tables = _locale_tables()
    required = ("scan.auth", "scan.loginUrl", "scan.user", "scan.pass",
                "scan.marker", "scan.protected")
    for locale, keys in tables.items():
        assert not [key for key in required if key not in keys], locale


def test_profile_chips_map_to_backend_profiles():
    js = _read("app.js")
    assert re.search(r'quick:\s*\{[^}]*backend:\s*"quick"', js)
    assert re.search(r'standard:\s*\{[^}]*backend:\s*"standard"', js)
    assert re.search(r'deep:\s*\{[^}]*backend:\s*"full"', js)
    assert re.search(r"profile:\s*backendProfile\(\)", js)


def test_layout_classes_used_by_the_console_have_rules():
    css = _read("app.css")
    for name in ("agg-row", "agg", "ai-box", "auth-box", "auth-grid", "exports", "tools-row"):
        assert "." + name in css, name


def _top_level_tokens(value: str) -> list[str]:
    out: list[str] = []
    depth = 0
    current = ""
    for char in value:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if char.isspace() and depth == 0:
            if current:
                out.append(current)
                current = ""
        else:
            current += char
    if current:
        out.append(current)
    return out


def test_check_rows_declare_four_columns():
    css = _read("app.css")
    block = re.search(r"\.check-row\s*\{(.*?)\}", css, re.S)
    assert block, "missing .check-row rule"
    columns = re.search(r"grid-template-columns:\s*([^;]+);", block.group(1))
    assert columns and len(_top_level_tokens(columns.group(1))) == 4


def test_inflight_work_cannot_be_clobbered_by_a_late_response():
    """Two races found by the browser flow, pinned as source invariants:
    a poll answers for a job that is no longer current, and the async
    restore-latest/history load lands after a new scan started."""
    js = _read("app.js")
    assert "if (jobId !== state.jobId) return;" in js
    assert 'if (state.jobId || state.timer || state.status.kind === "live") return;' in js
    assert 'if (state.timer || state.status.kind === "live")' in js
    assert "if (snapshot && snapshot.id && state.jobId && snapshot.id !== state.jobId) return;" in js


def test_inflight_work_cannot_be_clobbered_by_a_late_response():
    """Two races found by the browser flow, pinned as source invariants:
    a poll answers for a job that is no longer current, and the async
    restore-latest/history load lands after a new scan started."""
    js = _read("app.js")
    assert "if (jobId !== state.jobId) return;" in js
    assert 'if (state.jobId || state.timer || state.status.kind === "live") return;' in js
    assert 'if (state.timer || state.status.kind === "live")' in js
    assert "if (snapshot && snapshot.id && state.jobId && snapshot.id !== state.jobId) return;" in js
