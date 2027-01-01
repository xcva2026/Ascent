"""Render a self-contained screenshot page of the web console.

The live UI talks to a Python server; a screenshot pipeline has no server. This
tool inlines the real CSS and JS, then stubs fetch with data captured from a real
run, so a screenshot shows the actual UI with actual findings instead of a mockup
that drifts from the code.

    python tools/make_demo.py --report reports/uidemo/<job>/lowhunt-*.json --out docs/demo-results.html
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

STATIC = ROOT / "lowhunt" / "webui" / "static"


def load_report(pattern: str) -> dict:
    matches = sorted(glob.glob(pattern))
    if not matches:
        raise SystemExit(f"no report matches {pattern}")
    with open(matches[-1], "r", encoding="utf-8") as fh:
        return json.load(fh)


def build(results: list[dict], checks: list[dict], meta: dict) -> str:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    i18n_js = (STATIC / "i18n.js").read_text(encoding="utf-8")

    history = []
    for index, result in enumerate(results):
        history.append({
            "id": "demo" + str(index),
            "created": result.get("started_at") or "",
            "finished": result.get("finished_at") or "",
            "status": "done",
            "targets": [result["target"]["url"]],
            "counts": result.get("counts") or {},
            "findings": sum(int(v) for v in (result.get("counts") or {}).values()),
            "risk_score": result.get("risk_score") or 0,
            "reports": [],
            "detail": [result],
        })

    fixture = {
        "meta": meta,
        "checks": {"checks": checks},
        "history": {"history": [{k: v for k, v in row.items() if k != "detail"} for row in history]},
        "details": {row["id"]: row for row in history},
    }

    # "</script>" inside a captured response body would close the inline tag early;
    # escaping the slash keeps the JSON valid and the document intact.
    payload = json.dumps(fixture, ensure_ascii=False).replace("</", "<\\/")
    stub = (
        "<script>\n"
        "window.__FIXTURE__ = " + payload + ";\n"
        "window.fetch = function (url) {\n"
        "  var f = window.__FIXTURE__, body = {};\n"
        "  if (url.indexOf('/api/v1/meta') >= 0) body = f.meta;\n"
        "  else if (url.indexOf('/api/v1/checks') >= 0) body = f.checks;\n"
        "  else if (url.indexOf('/api/v1/history/') >= 0) body = f.details[url.split('/').pop()] || {};\n"
        "  else if (url.indexOf('/api/v1/history') >= 0) body = f.history;\n"
        "  return Promise.resolve({ ok: true, status: 200, statusText: 'OK',\n"
        "    json: function () { return Promise.resolve(body); } });\n"
        "};\n"
        "</script>\n"
    )

    html = html.replace('<link rel="stylesheet" href="/static/app.css">', "<style>" + css + "</style>")
    html = html.replace('<script src="/static/i18n.js"></script>', "<script>" + i18n_js + "</script>")
    html = html.replace('<script src="/static/app.js"></script>', stub + "<script>" + js + "</script>")
    return html


def main() -> int:
    parser = argparse.ArgumentParser(description="build a static console snapshot")
    parser.add_argument("--report", required=True, help="glob of JSON report(s) to embed")
    parser.add_argument("--out", default="docs/demo.html")
    parser.add_argument("--view", default="results", choices=["scan", "results", "checks", "history"])
    parser.add_argument("--lang", default="zh")
    parser.add_argument("--ui-lang", default="", choices=["", "zh", "en", "ja"],
                        help="force the console language in the snapshot")
    args = parser.parse_args()

    from lowhunt import __version__
    from lowhunt import i18n
    from lowhunt.registry import discover

    i18n.set_language(args.lang)
    zh = getattr(i18n, "CHECKS_ZH", {}) or {}
    checks = [{
        "id": m.id, "name": m.name, "name_zh": zh.get(m.id) or m.name,
        "severity": m.severity.name.lower(), "tags": list(m.tags), "cwe": list(m.cwe),
        "owasp": list(m.owasp), "summary": m.summary, "remediation": m.remediation,
        "cost": m.cost, "aggressive": bool(m.aggressive),
    } for m in discover()]
    checks.sort(key=lambda row: row["id"])

    results = []
    for pattern in args.report.split(os.pathsep) if os.pathsep in args.report else [args.report]:
        results.append(load_report(pattern))

    meta = {"tool": "lowhunt", "version": __version__, "checks": len(checks),
            "formats": ["json", "html", "sarif", "markdown"],
            "severities": ["critical", "high", "medium", "low", "info"],
            "defaults": {"concurrency": 10, "rate": 15, "max_pages": 80,
                         "max_depth": 3, "min_severity": "info", "timeout": 15}}

    page = build(results, checks, meta)
    if args.view != "scan" or args.ui_lang:
        bits = []
        if args.ui_lang:
            bits.append("setTimeout(function(){ LH_SET_LANG('" + args.ui_lang + "'); }, 20);")
        if args.view != "scan":
            bits.append("setTimeout(function(){ show('" + args.view + "', true); }, 40);")
        page = page.replace("</body>", "<script>" + " ".join(bits) + "</script></body>")
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    print(f"wrote {out} ({len(page) // 1024} KiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
