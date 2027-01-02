"""Single-file HTML report: no CDN, no JS framework, no external font.

Designed to be attached to an email or dropped in a shared drive and still
render exactly the same in five years. The only styling is one inlined
stylesheet; the only interactivity is native ``<details>``.
"""

from __future__ import annotations

import html

from lowhunt import i18n
from lowhunt import repro
from lowhunt.models import Finding, ScanResult, Severity
from lowhunt.report.base import Reporter

_CSS = """
:root{--bg:#0f1116;--panel:#171a21;--border:#262b36;--fg:#e6e9ef;--muted:#9aa4b2;
--crit:#ff4d6d;--high:#ff7a45;--med:#ffc53d;--low:#4dabf7;--info:#8f98a8}
*{box-sizing:border-box}
body{margin:0;padding:32px;background:var(--bg);color:var(--fg);
font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",sans-serif}
h1{font-size:24px;margin:0 0 4px}
h2{font-size:17px;margin:32px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--border)}
a{color:var(--low)}
.meta{color:var(--muted);font-size:13px}
.muted{color:var(--muted);font-size:12px}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:12px;
padding:14px 18px;margin:18px 0}
.panel h2{margin:0 0 8px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:20px 0}
.inventory{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0 4px;font-size:12px;color:var(--muted)}
.inventory .chip{border:1px solid var(--border);border-radius:999px;padding:3px 10px}
.inventory .grade{color:#7cf7a0;border-color:#2f6b41}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;
padding:14px 18px;min-width:104px}
.card .n{font-size:24px;font-weight:600;line-height:1.2}
.card .l{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.rate-curve{display:block;width:100%;height:48px;margin:8px 0 4px;color:#38ff9e}
.panel h2{font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.crit{color:var(--crit)}.high{color:var(--high)}.med{color:var(--med)}
.low{color:var(--low)}.info{color:var(--info)}
table{width:100%;border-collapse:collapse;margin:12px 0;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
tr:hover td{background:#1c2029}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
code{background:#1c2029;padding:1px 5px;border-radius:4px;font-size:12.5px}
pre{background:#0b0d11;border:1px solid var(--border);border-radius:8px;padding:12px;
overflow:auto;font-size:12.5px;max-height:420px;white-space:pre-wrap;word-break:break-word}
.finding{background:var(--panel);border:1px solid var(--border);border-left-width:4px;
border-radius:8px;padding:16px 18px;margin:14px 0}
.finding.crit{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}
.finding.med{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}
.finding.info{border-left-color:var(--info)}
.badge{display:inline-block;font-size:11px;text-transform:uppercase;letter-spacing:.06em;
padding:2px 8px;border-radius:20px;border:1px solid currentColor;margin-right:6px}
.filter{display:flex;gap:8px;flex-wrap:wrap;margin:18px 0;align-items:center}
.filter button{background:var(--panel);color:var(--fg);border:1px solid var(--border);
border-radius:20px;padding:5px 14px;font-size:13px;cursor:pointer;font-family:inherit}
.filter button:hover{border-color:var(--muted)}
.filter button.on{border-color:var(--low);color:var(--low)}
.filter button span{opacity:.55;margin-left:4px}
.finding[hidden]{display:none}
details{margin-top:10px}
summary{cursor:pointer;color:var(--muted);font-size:13px}
ul{margin:6px 0 0;padding-left:20px}
.empty{color:var(--muted);font-style:italic}
.masthead{display:flex;gap:20px;align-items:center;flex-wrap:wrap;background:var(--panel);
border:1px solid var(--border);border-radius:14px;padding:18px 22px;margin:18px 0}
.ring{width:78px;height:78px;flex:0 0 auto}
.ring circle{fill:none;stroke-width:8}
.ring .bg{stroke:#242a36}
.ring .fg{stroke:var(--low);stroke-linecap:round;transform:rotate(-90deg);
transform-origin:50% 50%}
.ring text{fill:var(--fg);font-size:20px;font-weight:600;text-anchor:middle}
.masthead h1{margin:0 0 2px}
.search{flex:1 1 220px;min-width:180px;background:#0b0d11;border:1px solid var(--border);
color:var(--fg);border-radius:20px;padding:8px 14px;font:inherit;font-size:13px}
.search:focus{outline:none;border-color:var(--low)}
.filter{position:sticky;top:0;background:rgba(15,17,22,.94);backdrop-filter:blur(6px);
padding:10px 0;z-index:5}
@media print{body{background:#fff;color:#111}.filter,.search{display:none}
.finding{break-inside:avoid;background:#fff}}
"""

_FILTER_JS = """
(function(){
  var bar = document.querySelector('.filter');
  if(!bar) return;
  bar.addEventListener('click', function(e){
    var btn = e.target.closest('button');
    if(!btn) return;
    var want = btn.getAttribute('data-sev');
    Array.prototype.forEach.call(bar.querySelectorAll('button'), function(b){
      b.classList.toggle('on', b === btn);
    });
    Array.prototype.forEach.call(document.querySelectorAll('.finding'), function(el){
      el.hidden = want !== 'all' && el.getAttribute('data-sev') !== want;
    });
  });
  var search = document.querySelector('.search');
  if(search){
    search.addEventListener('input', function(){
      var q = search.value.toLowerCase();
      Array.prototype.forEach.call(document.querySelectorAll('.finding'), function(el){
        el.hidden = q !== '' && el.textContent.toLowerCase().indexOf(q) < 0;
      });
    });
  }
})();
"""

_SEV_CLASS = {
    Severity.CRITICAL: "crit",
    Severity.HIGH: "high",
    Severity.MEDIUM: "med",
    Severity.LOW: "low",
    Severity.INFO: "info",
}

_ORDER = (
    Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO,
)


class HtmlReporter(Reporter):
    name = "html"
    extension = "html"

    def render(self, result: ScanResult) -> str:
        esc = html.escape
        body: list[str] = []
        body.extend(self._head(result, esc))
        body.extend(self._inventory(result, esc))
        body.extend(self._cards(result))
        body.extend(self._rate_curve(result))
        body.extend(self._fix_first(result, esc))
        body.extend(self._summary(result, esc))
        if result.findings:
            body.extend(self._filter_bar(result))
            body.extend(self._findings(result, esc))
        else:
            body.append("<p class='empty'>" + i18n.t("no_findings") + "</p>")
        body.extend(self._errors(result, esc))
        if result.findings:
            body.append(f"<script>{_FILTER_JS}</script>")
        body.append("</body></html>")
        return "\n".join(body)

    @staticmethod
    def _inventory(result: ScanResult, esc) -> list[str]:
        """Stack, grade and surface count - the same facts the UI shows."""
        chips: list[str] = []
        if result.grade:
            chips.append(
                f"<span class='chip grade'>grade {esc(result.grade)} "
                f"{result.score}/100</span>"
            )
        endpoints = (result.surface or {}).get("endpoint_count", 0)
        if endpoints:
            chips.append(f"<span class='chip'>{endpoints} endpoints</span>")
        for name in (result.tech or [])[:10]:
            chips.append(f"<span class='chip'>{esc(name)}</span>")
        if not chips:
            return []
        return ["<div class='inventory'>" + "".join(chips) + "</div>"]

    @staticmethod
    def _filter_bar(result: ScanResult) -> list[str]:
        counts = result.counts()
        buttons = [
            f"<button data-sev='all' class='on'>{i18n.t('all')}"
            f"<span>{len(result.findings)}</span></button>"
        ]
        for level in _ORDER:
            count = counts.get(level.name.lower(), 0)
            if not count:
                continue
            buttons.append(
                f"<button data-sev='{level.name.lower()}'>{i18n.severity_label(level.name)}"
                f"<span>{count}</span></button>"
            )
        return [f"<div class='filter'>{''.join(buttons)}</div>"]

    # -- sections ---------------------------------------------------------- #

    @staticmethod
    def _head(result: ScanResult, esc) -> list[str]:
        lang = "zh-CN" if i18n.is_chinese() else i18n.language()
        score = max(0.0, min(100.0, float(result.score or 0)))
        dash = 2 * 3.14159 * 33
        offset = dash * (1 - score / 100)
        ring = (
            "<svg class='ring' viewBox='0 0 78 78' role='img' aria-label='grade'>"
            "<circle class='bg' cx='39' cy='39' r='33'></circle>"
            f"<circle class='fg' cx='39' cy='39' r='33' stroke-dasharray='{dash:.1f}' "
            f"stroke-dashoffset='{offset:.1f}'></circle>"
            f"<text x='39' y='46'>{esc(result.grade or '?')}</text></svg>"
        )
        return [
            f"<!doctype html><html lang='{lang}'><head><meta charset='utf-8'>",
            "<meta name='viewport' content='width=device-width,initial-scale=1'>",
            f"<title>{i18n.t('report_title')} — {esc(result.target.url)}</title>",
            f"<style>{_CSS}</style></head><body>",
            "<div class='masthead'>",
            ring,
            "<div>",
            f"<h1>{i18n.t('report_title')}</h1>",
            f"<div class='meta'>{esc(result.target.url)} · lowhunt {esc(result.version)} · "
            f"{esc(result.started_at)} → {esc(result.finished_at)}</div>",
            "</div>",
            f"<input class='search' type='search' placeholder=\"{i18n.t('search')}\">",
            "</div>",
            "<div class='cards'>",
        ]

    @staticmethod
    def _cards(result: ScanResult) -> list[str]:
        counts = result.counts()
        stats = result.stats
        cards = [
            f"<div class='card'><div class='n {_SEV_CLASS[level]}'>"
            f"{counts.get(level.name.lower(), 0)}</div>"
            f"<div class='l'>{i18n.severity_label(level.name)}</div></div>"
            for level in _ORDER
        ]
        cards.append(
            f"<div class='card'><div class='n'>{result.risk_score}</div>"
            f"<div class='l'>{i18n.t('risk')}</div></div>"
        )
        cards.append(
            f"<div class='card'><div class='n'>{stats.requests}</div>"
            f"<div class='l'>{i18n.t('requests')}</div></div>"
        )
        cards.append(
            f"<div class='card'><div class='n'>{stats.cached + stats.coalesced}</div>"
            f"<div class='l'>{i18n.t('saved')}</div></div>"
        )
        cards.append(
            f"<div class='card'><div class='n'>{stats.elapsed_s}s</div>"
            f"<div class='l'>{i18n.t('elapsed')}</div></div>"
        )
        cards.append("</div>")
        return cards

    @staticmethod
    def _rate_curve(result: ScanResult) -> list[str]:
        """Requests per second over the scan, drawn from the transport's samples.

        A rate that collapses halfway through a scan explains a report full of
        "not found" far better than any sentence, and it is the one number that
        cannot be recovered from the findings list afterwards.
        """
        samples = list(getattr(result.stats, "rate_samples", None) or [])
        points: list[tuple[float, float]] = []
        peak = 0.0
        for (start, before), (end, after) in zip(samples, samples[1:]):
            span = end - start
            if span <= 0:
                continue
            rate = max(0.0, (after - before) / span)
            peak = max(peak, rate)
            points.append((end, rate))
        if len(points) < 2 or peak <= 0:
            return []
        width, height, pad = 320.0, 48.0, 3.0
        total = points[-1][0] or 1.0
        coords = " ".join(
            "%.1f,%.1f" % (width * moment / total,
                           height - pad - (height - 2 * pad) * (rate / peak))
            for moment, rate in points
        )
        label = i18n.t("requests") + "/s"
        return [
            "<div class='panel'><h2>%s</h2>" % label,
            "<svg class='rate-curve' viewBox='0 0 %.0f %.0f' preserveAspectRatio='none' "
            "role='img' aria-label='%s'>"
            "<polyline points='%s' fill='none' stroke='currentColor' stroke-width='1.5'/>"
            "</svg>" % (width, height, label, coords),
            "<div class='meta'>%s %.1f %s</div></div>" % (i18n.t("peak"), peak, label),
        ]

    @staticmethod
    def _fix_first(result: ScanResult, esc) -> list[str]:
        """The same ranked queue head the Markdown report opens with."""
        ranked = result.fix_first(limit=5)
        if not ranked:
            return []
        lines = [
            "<h2>" + i18n.t("fix_first") + "</h2>",
            "<table><tr><th>#</th><th>" + i18n.t("priority") + "</th><th>"
            + i18n.t("col_id") + "</th><th>" + i18n.t("col_title") + "</th><th>"
            + i18n.t("why") + "</th></tr>",
        ]
        for index, item in enumerate(ranked, 1):
            check_id = str(item.get("check") or "")
            title = i18n.check_title(check_id, str(item.get("title") or check_id))
            lines.append(
                f"<tr><td>{index}</td><td><strong>{esc(str(item.get('priority', '')))}</strong></td>"
                f"<td><code>{esc(check_id)}</code></td>"
                f"<td>{esc(title)}</td><td class='meta'>{esc(str(item.get('why') or ''))}</td></tr>"
            )
        lines.append("</table>")
        return lines

    @staticmethod
    def _summary(result: ScanResult, esc) -> list[str]:
        grouped: dict[str, list[Finding]] = {}
        for finding in result.sorted_findings():
            grouped.setdefault(finding.check_id, []).append(finding)
        if not grouped:
            return ["<h2>" + i18n.t("summary") + "</h2>"]
        lines = [
            "<h2>" + i18n.t("summary") + "</h2>",
            "<table><tr><th>" + i18n.t("col_id") + "</th><th>" + i18n.t("col_sev")
            + "</th><th>" + i18n.t("col_title") + "</th><th>" + i18n.t("col_hits")
            + "</th><th>" + i18n.t("col_conf") + "</th></tr>",
        ]
        for check_id, items in grouped.items():
            top = items[0]
            lines.append(
                f"<tr><td><code>{esc(check_id)}</code></td>"
                f"<td class='{_SEV_CLASS[top.severity]}'>"
                f"{i18n.severity_label(top.severity.name)}</td>"
                f"<td>{esc(i18n.check_title(str(check_id), str(top.title)))}</td><td>{len(items)}</td>"
                f"<td>{i18n.confidence_label(top.confidence.name)}</td></tr>"
            )
        lines.append("</table>")
        return lines

    def _findings(self, result: ScanResult, esc) -> list[str]:
        grouped: dict[str, list[Finding]] = {}
        for finding in result.sorted_findings():
            grouped.setdefault(finding.check_id, []).append(finding)

        lines = ["<h2>" + i18n.t("findings") + "</h2>"]
        for check_id, items in grouped.items():
            top = items[0]
            css = _SEV_CLASS[top.severity]
            lines.append(
                f"<div class='finding {css}' data-sev='{top.severity.name.lower()}'>"
            )
            lines.append(
                f"<span class='badge {css}'>{top.severity.label}</span>"
                f"<span class='badge'>{top.confidence.label}</span>"
                f"<strong>{esc(i18n.check_title(str(check_id), str(top.title)))}</strong>"
                f" <code>{esc(check_id)}</code>"
            )
            lines.append(f"<p>{esc(top.summary)}</p>")
            if top.remediation:
                lines.append(
                    f"<details open><summary>{i18n.t('remediation')}</summary>"
                    f"<p>{esc(top.remediation)}</p></details>"
                )
            refs = []
            if top.cwe:
                refs.append("CWE: " + ", ".join(esc(c) for c in top.cwe))
            if top.owasp:
                refs.append("OWASP: " + ", ".join(esc(o) for o in top.owasp))
            if refs:
                lines.append(f"<div class='meta'>{' · '.join(refs)}</div>")
            lines.append(
                f"<details><summary>{i18n.t('affected')} ({len(items)})</summary><ul>"
            )
            for item in items[:80]:
                lines.append(
                    f"<li><code>{esc(item.url)}</code> — {esc(item.summary)}</li>"
                )
            if len(items) > 80:
                lines.append(f"<li>… {i18n.t('more')} {len(items) - 80}</li>")
            lines.append("</ul></details>")
            command, note = repro.for_finding(top)
            if command:
                lines.append(
                    f"<details><summary>{i18n.t('reproduce')}</summary><pre>"
                    + esc(command)
                    + "</pre>"
                    + (f"<p class='meta'>{esc(note)}</p>" if note else "")
                    + "</details>"
                )
            if self.include_evidence:
                lines.extend(_evidence(top, esc))
            lines.append("</div>")
        return lines

    @staticmethod
    def _errors(result: ScanResult, esc) -> list[str]:
        if not result.errors:
            return []
        lines = ["<h2>" + i18n.t("check_errors") + "</h2><ul>"]
        for err in result.errors[:50]:
            lines.append(f"<li><code>{esc(err)}</code></li>")
        lines.append("</ul>")
        return lines


def _evidence(finding: Finding, esc) -> list[str]:
    evidence = finding.evidence
    if not evidence or not (evidence.request or evidence.response):
        return []
    lines = ["<details><summary>" + i18n.t("evidence") + "</summary>"]
    if evidence.request:
        lines.append(f"<pre>{esc(evidence.request)}</pre>")
    if evidence.response:
        lines.append(f"<pre>{esc(evidence.response)}</pre>")
    if evidence.note:
        lines.append(f"<p class='meta'>{esc(evidence.note)}</p>")
    lines.append("</details>")
    return lines


__all__ = ["HtmlReporter"]
