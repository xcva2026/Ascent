/* lowhunt console - vanilla JS, no build step, no framework.
   Everything the UI can do maps to one JSON call; the scan itself runs in the
   Python process, which is the only place a command ever executes. */
"use strict";

var SEVERITIES = ["critical", "high", "medium", "low", "info"];
function sevLabel(sev) { return T("results." + sev); }
function confLabel(conf) { return T("results." + (conf === "confirmed" ? "confirmed" : conf === "firm" ? "firm" : "tentative")); }

var state = {
  jobId: null,
  next: 0,
  timer: null,
  startedAt: 0,
  results: [],
  findings: [],
  checks: [],
  history: [],
  reports: [],
  profile: "standard",
  pollFails: 0,
  filter: { sev: "all", conf: "all", tag: "all", q: "" },
  status: { kind: "", key: "status.idle" },
  activeCheck: null
};

function $(id) { return document.getElementById(id); }
function T(key, params) { return window.LH_T ? window.LH_T(key, params) : key; }
function uiLang() { return window.LH_LANG || "zh"; }
function pad2(n) { return (n < 10 ? "0" : "") + n; }
/* Stored timestamps are UTC ISO strings; show them in the reader's own zone
   instead of printing the raw UTC clock (which read as 8 hours off in CST). */
function localTime(iso) {
  if (!iso) return "";
  var date = new Date(iso);
  if (isNaN(date.getTime())) {
    return String(iso).replace("T", " ").replace("+00:00", "");
  }
  return date.getFullYear() + "-" + pad2(date.getMonth() + 1) + "-" + pad2(date.getDate()) +
    " " + pad2(date.getHours()) + ":" + pad2(date.getMinutes()) + ":" + pad2(date.getSeconds());
}
function localCheckName(check) {
  var lang = window.LH_LANG || "zh";
  if (lang === "zh") return check.name_zh || check.name;
  if (lang === "ja") return check.name_ja || check.name;
  return check.name;
}
function el(tag, cls, text) {
  var node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
var API_TOKEN = (function () {
  // the fragment never reaches the server, so it stays out of access logs,
  // Referer headers and screenshots
  var match = /[#&?]token=([^&]+)/.exec(location.hash + location.search);
  if (match) {
    sessionStorage.setItem("lowhunt.token", match[1]);
    return match[1];
  }
  return sessionStorage.getItem("lowhunt.token") || "";
})();

function api(path, options) {
  options = options || {};
  if (API_TOKEN) {
    options.headers = Object.assign({}, options.headers, { "X-Lowhunt-Token": API_TOKEN });
  }
  return fetch(path, options).then(function (response) {
    return response.json().then(function (body) {
      if (!response.ok) throw new Error(body && body.error ? body.error : response.status + " " + response.statusText);
      return body;
    });
  });
}

/* ── navigation ─────────────────────────────────────────────────────── */
var VIEWS = ["scan", "results", "history", "checks", "diff"];

function show(view, silent) {
  if (!silent && location.hash.slice(1) !== view) location.hash = view;
  VIEWS.forEach(function (name) {
    var node = $("view-" + name);
    if (node) node.hidden = name !== view;
  });
  document.querySelectorAll(".nav").forEach(function (button) {
    button.setAttribute("aria-current", button.dataset.view === view ? "page" : "false");
  });
  if (view === "history") loadHistory();
  if (view === "checks") ensureChecks();
  if (view === "diff") fillDiffSelects();
  if (view === "results" && !state.findings.length) restoreLatest();
}

/* Opening #results before scanning shows the most recent stored run instead of
   an empty table - deep links are useful, empty states are not. */
function restoreLatest() {
  // Never restore over a run in progress: a cancelled/empty run shows the
  // results view with 0 findings, and the async history load used to land after
  // the user already started the next scan, replacing its job id with the old one.
  if (state.jobId || state.timer || state.status.kind === "live") return;
  loadHistory().then(function () {
    if (state.jobId || state.timer || state.status.kind === "live") return;
    if (!state.findings.length && state.history.length) openHistory(state.history[0].id);
  });
}

/* ── status line ────────────────────────────────────────────────────── */
function setStatus(kind, key) {
  state.status = { kind: kind, key: key };
  var dot = $("status-dot");
  dot.className = "dot" + (kind ? " " + kind : "");
  $("status-text").textContent = T(key);
}

/* ── scan form ──────────────────────────────────────────────────────── */
/* Each chip carries both the preset numbers and the backend profile name: the
   profile decides which catalogue rows run, so it has to travel with the job or
   the selector is decoration. "custom" keeps the numbers the user typed and runs
   the full catalogue (no silent downgrade). */
var PROFILES = {
  quick: { backend: "quick", concurrency: 6, rate: 8, max_pages: 25, max_depth: 2, max_requests: 800 },
  standard: { backend: "standard", concurrency: 10, rate: 15, max_pages: 80, max_depth: 3, max_requests: 3000 },
  deep: { backend: "full", concurrency: 14, rate: 20, max_pages: 300, max_depth: 5, max_requests: 12000 }
};

function backendProfile() {
  var preset = PROFILES[state.profile];
  return preset ? preset.backend : "full";
}

function applyProfile(name) {
  state.profile = name;
  document.querySelectorAll(".chip.profile").forEach(function (chip) {
    chip.classList.toggle("on", chip.dataset.profile === name);
  });
  var preset = PROFILES[name];
  if (!preset) return;
  $("concurrency").value = preset.concurrency;
  $("rate").value = preset.rate;
  $("max_pages").value = preset.max_pages;
  $("max_depth").value = preset.max_depth;
  $("max_requests").value = preset.max_requests;
}

function setAdvancedLabel() {
  var box = $("advanced");
  var button = $("toggle-advanced");
  if (box && button) button.textContent = T(box.hidden ? "scan.advanced" : "scan.advancedClose");
}

function scanOptions() {
  var options = buildOptions();
  return options;
}

function buildOptions() {
  return {
    profile: backendProfile(),
    concurrency: Number($("concurrency").value || 10),
    rate: Number($("rate").value || 0),
    max_pages: Number($("max_pages").value || 80),
    max_depth: Number($("max_depth").value || 3),
    max_requests: Number($("max_requests").value || 3000),
    min_severity: $("min_severity").value,
    aggressive: $("aggressive").checked,
    verify_tls: $("verify_tls").checked,
    include_evidence: $("include_evidence").checked,
    respect_robots: $("respect_robots").checked,
    cookies: $("cookies").value,
    headers: $("headers").value,
    formats: ["json", "html", "sarif", "markdown"]
  };
  var loginUrl = ($("auth_url") && $("auth_url").value || "").trim();
  if (loginUrl) {
    options.auth = {
      login_url: loginUrl,
      username: $("auth_user").value,
      password: $("auth_pass").value,
      success_marker: $("auth_marker").value,
      protected_paths: ($("auth_paths").value || "").split(",")
        .map(function (part) { return part.trim(); })
        .filter(Boolean)
    };
  }
  return options;
}

function startScan() {
  var targets = $("targets").value;
  if (!targets.trim()) { flashHint(T("scan.noTarget")); return; }
  var payload = { targets: targets, options: scanOptions() };
  if (state.timer) { clearInterval(state.timer); state.timer = null; }
  setStatus("live", "status.starting");
  $("start").disabled = true;
  $("cancel").disabled = false;
  $("live").hidden = false;
  $("log").textContent = "";
  state.jobId = null;
  state.next = 0;
  state.pollFails = 0;
  state.reports = [];
  state.startedAt = Date.now();
  api("/api/v1/jobs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  }).then(function (created) {
    state.jobId = created.id;
    setStatus("live", "status.running");
    $("live-target").textContent = created.targets.join("  ·  ");
    state.timer = setInterval(poll, 450);
    poll();
  }).catch(function (error) {
    setStatus("bad", "status.error");
    $("start").disabled = false;
    $("cancel").disabled = true;
    pushLog("warn", "启动失败: " + error.message);
  });
}

function flashHint(text) {
  var hint = $("hint");
  hint.textContent = text;
  hint.style.color = "var(--red)";
  setTimeout(function () { hint.textContent = T("scan.hint"); hint.style.color = ""; }, 2200);
}

function cancelScan() {
  if (!state.jobId) return;
  api("/api/v1/jobs/" + state.jobId + "/cancel", { method: "POST" })
    .catch(function (error) { pushLog("warn", "取消失败: " + error.message); });
}

function poll() {
  if (!state.jobId) return;
  var jobId = state.jobId;
  var since = state.next;
  api("/api/v1/jobs/" + jobId + "?since=" + since).then(function (snapshot) {
    // A poll asked for job A can answer after the user already started job B;
    // applying it would overwrite B's progress, clear its timer and show A's
    // results as B's.
    if (jobId !== state.jobId) return;
    state.pollFails = 0;
    state.next = snapshot.next || state.next;
    (snapshot.events || []).forEach(handleEvent);
    var progress = snapshot.progress || {};
    $("s-pages").textContent = progress.pages || 0;
    $("s-req").textContent = progress.requests || 0;
    $("s-find").textContent = progress.findings || 0;
    $("s-err").textContent = progress.check_errors || 0;
    var total = Math.max(progress.targets || 1, 1);
    var done = Math.max((progress.target_index || 1) - 1, 0);
    var ratio = Math.min(1, (done + Math.min(progress.pages || 0, 80) / 80) / total);
    $("bar").style.width = Math.round(ratio * 100) + "%";
    $("live-elapsed").textContent = ((Date.now() - state.startedAt) / 1000).toFixed(1) + "s";
    if (snapshot.status === "done" || snapshot.status === "cancelled" || snapshot.status === "error") {
      finish(snapshot);
    }
  }).catch(function (error) {
    if (jobId !== state.jobId) return;
    // A vanished job (server restarted) or a dropped connection should not
    // leave the console polling forever with a disabled Start button.
    state.pollFails = (state.pollFails || 0) + 1;
    pushLog("warn", "轮询失败: " + error.message);
    if (state.pollFails >= 6) {
      if (state.timer) { clearInterval(state.timer); state.timer = null; }
      $("cancel").disabled = true;
      $("start").disabled = false;
      setStatus("bad", "status.error");
      pushLog("warn", "任务状态已不可用，已停止轮询");
    }
  });
}

function finish(snapshot) {
  if (snapshot && snapshot.id && state.jobId && snapshot.id !== state.jobId) return;
  if (state.timer) { clearInterval(state.timer); state.timer = null; }
  $("cancel").disabled = true;
  $("start").disabled = false;
  $("bar").style.width = "100%";
  if (snapshot.status === "error") {
    setStatus("bad", "status.error");
    pushLog("warn", snapshot.error || "扫描失败");
    return;
  }
  setStatus(snapshot.status === "done" ? "done" : "bad",
            snapshot.status === "done" ? "status.done" : "status.stopped");
  state.results = snapshot.results || [];
  state.reports = snapshot.reports || [];
  buildFindings();
  renderResults();
  show("results", true);
  location.hash = "results";
  loadHistory();
}

function handleEvent(event) {
  if (event.kind === "page") {
    pushLog("page", "GET " + event.status + "  " + event.url);
  } else if (event.kind === "finding") {
    pushLog("finding", "[" + sevLabel(event.severity) + "] " + event.check + "  " + event.title);
  } else if (event.kind === "warn") {
    pushLog("warn", event.message);
  } else if (event.kind === "target") {
    $("live-target").textContent = event.target;
    pushLog("page", "--- 目标 " + event.index + "/" + event.total + " : " + event.target);
  } else if (event.kind === "start") {
    pushLog("done", "引擎启动 · " + event.checks + " 项检查");
  } else if (event.kind === "result") {
    pushLog("done", "完成 " + event.target + " · " + event.pages + " 页 / " + event.requests + " 请求 · 风险 " + event.risk_score);
  } else if (event.kind === "done") {
    pushLog("done", "扫描结束 · 共 " + event.findings + " 条发现");
  } else if (event.kind === "info") {
    pushLog("page", event.message);
  } else if (event.kind === "error") {
    pushLog("warn", event.message);
  }
}

function pushLog(kind, text) {
  var log = $("log");
  var line = el("div");
  var stamp = el("span", "t", new Date().toLocaleTimeString("zh-CN", { hour12: false }) + "  ");
  line.appendChild(stamp);
  line.appendChild(el("span", "k-" + kind, text));
  log.appendChild(line);
  log.scrollTop = log.scrollHeight;
}

/* ── results ────────────────────────────────────────────────────────── */
function buildFindings() {
  var out = [];
  state.results.forEach(function (result, resultIndex) {
    (result.findings || []).forEach(function (finding, index) {
      finding._target = result.target && result.target.url;
      // The repro/explain endpoints index into the first stored JSON report, so
      // only findings from that result can be addressed by position.
      if (resultIndex === 0) finding._reproIndex = index;
      out.push(finding);
    });
  });
  state.findings = out;
}

function renderResults() {
  var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  state.findings.forEach(function (f) { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  var summary = $("summary");
  summary.textContent = "";
  ["critical", "high", "medium", "low", "info"].forEach(function (sev) {
    var card = el("div", "card " + sev);
    card.appendChild(el("b", null, counts[sev] || 0));
    card.appendChild(el("span", null, sevLabel(sev)));
    summary.appendChild(card);
  });
  var aggBox = $("agg");
  if (aggBox) { aggBox.hidden = true; aggBox.textContent = ""; }
  var targets = state.results.map(function (r) { return r.target.url; });
  $("results-sub").textContent = targets.length
    ? targets.join(" · ") + " · " + T("results.count", { n: state.findings.length })
    : T("results.empty");

  renderInventory();

  var urgent = (counts.critical || 0) + (counts.high || 0);
  var alertBox = $("high-alert");
  if (urgent > 0) {
    alertBox.hidden = false;
    alertBox.textContent = "";
    alertBox.appendChild(el("b", null, T("results.alert", { n: urgent })));
    alertBox.appendChild(document.createTextNode(T("results.alertHint")));
  } else {
    alertBox.hidden = true;
  }
  renderTagFilter();
  renderTable();
  renderExports();
}

function filtered() {
  var q = state.filter.q.toLowerCase();
  return state.findings.filter(function (f) {
    if (state.filter.sev !== "all" && f.severity !== state.filter.sev) return false;
    if (state.filter.conf !== "all" && f.confidence !== state.filter.conf) return false;
    if (state.filter.tag !== "all" && (f.tags || []).indexOf(state.filter.tag) < 0) return false;
    if (!q) return true;
    return (f.title + " " + f.url + " " + f.check + " " + (f.summary || "")).toLowerCase().indexOf(q) >= 0;
  });
}

function renderTable() {
  var rows = filtered();
  $("result-count").textContent = T("results.count", { n: rows.length });
  var body = document.querySelector("#findings tbody");
  body.textContent = "";
  if (!rows.length) {
    var empty = el("tr");
    var cell = el("td", "muted", T("results.noMatch"));
    cell.colSpan = 5;
    empty.appendChild(cell);
    body.appendChild(empty);
    return;
  }
  rows.forEach(function (finding) {
    var tr = el("tr");
    var sevCell = el("td");
    sevCell.appendChild(el("span", "sev sev-" + finding.severity, sevLabel(finding.severity)));
    tr.appendChild(sevCell);
    tr.appendChild(el("td", "mono", finding.check));
    tr.appendChild(el("td", null, finding.title));
    tr.appendChild(el("td", "url-cell", finding.url));
    tr.appendChild(el("td", "muted", confLabel(finding.confidence)));
    tr.addEventListener("click", function () { openDrawer(finding); });
    body.appendChild(tr);
  });
}

function renderInventory() {
  var box = $("inventory");
  var result = state.results[0];
  if (!result || (!result.tech && !result.grade)) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  box.textContent = "";
  if (result.grade) {
    box.appendChild(el("span", "grade", result.grade));
    box.appendChild(el("span", null, T("results.grade", { score: result.score })));
    box.appendChild(el("span", null, "·"));
    var surface = result.surface || {};
    box.appendChild(el("span", null, T("results.endpoints", { n: surface.endpoint_count || 0 })));
    if ((surface.params || []).length) {
      box.appendChild(el("span", null, T("results.params", { n: (surface.params || []).length })));
    }
    box.appendChild(el("span", null, "·"));
  }
  box.appendChild(el("span", null, T("results.stack")));
  (result.tech || []).slice(0, 10).forEach(function (name) {
    box.appendChild(el("span", "tag", name));
  });
}

function renderTagFilter() {
  var select = $("tag-filter");
  var seen = {};
  state.findings.forEach(function (finding) {
    (finding.tags || []).forEach(function (tag) { seen[tag] = true; });
  });
  var current = state.filter.tag;
  select.textContent = "";
  var all = el("option", null, T("results.tagAll"));
  all.value = "all";
  select.appendChild(all);
  Object.keys(seen).sort().forEach(function (tag) {
    var option = el("option", null, tag);
    option.value = tag;
    select.appendChild(option);
  });
  select.value = seen[current] ? current : "all";
  state.filter.tag = select.value;
}

function renderExports() {
  var box = $("exports");
  box.textContent = "";
  var seen = {};
  var reports = [];
  function add(paths) {
    (paths || []).forEach(function (path) {
      if (path && !seen[path]) { seen[path] = true; reports.push(path); }
    });
  }
  add(state.reports);
  state.results.forEach(function (result) { add(result._reports); });
  if (!reports.length) {
    var last = state.history[0];
    if (last && last.reports) add(last.reports);
  }
  if (!reports.length) { box.appendChild(el("span", "muted", T("results.noReports"))); return; }
  box.appendChild(el("span", "muted", T("results.reports")));
  var suffix = API_TOKEN ? "&token=" + encodeURIComponent(API_TOKEN) : "";
  reports.forEach(function (path) {
    var ext = path.slice(path.lastIndexOf(".") + 1).toUpperCase();
    var link = el("a", "chip", ext);
    link.href = "/api/v1/file?path=" + encodeURIComponent(path) + suffix;
    link.target = "_blank";
    link.style.textDecoration = "none";
    box.appendChild(link);
  });
}

function openDrawer(finding) {
  $("drawer-title").textContent = finding.title;
  $("drawer-summary").textContent = finding.summary || "—";
  $("drawer-fix").textContent = finding.remediation || "—";
  var tags = $("drawer-tags");
  tags.textContent = "";
  var head = el("span", "sev sev-" + finding.severity, sevLabel(finding.severity));
  tags.appendChild(head);
  tags.appendChild(el("span", "chip", finding.check));
  tags.appendChild(el("span", "chip", confLabel(finding.confidence)));
  (finding.cwe || []).forEach(function (cwe) { tags.appendChild(el("span", "chip", cwe)); });
  (finding.tags || []).slice(0, 4).forEach(function (tag) { tags.appendChild(el("span", "chip", "#" + tag)); });
  var evidence = finding.evidence || {};
  var parts = [];
  if (evidence.request) parts.push("── 请求 ──\n" + evidence.request);
  if (evidence.response) parts.push("── 响应 ──\n" + evidence.response);
  if (evidence.matched && evidence.matched.length) parts.push("── 命中 ──\n" + evidence.matched.join("\n"));
  if (evidence.note) parts.push("── 说明 ──\n" + evidence.note);
  $("drawer-evidence").textContent = parts.length ? parts.join("\n\n")
    : (finding.url + "\n" + T("drawer.noEvidence"));
  state.currentFinding = finding;
  var repro = $("drawer-repro");
  if (repro) repro.textContent = "—";
  $("drawer").hidden = false;
}

/* ── history ────────────────────────────────────────────────────────── */
function loadHistory() {
  return api("/api/v1/history").then(function (data) {
    state.history = data.history || [];
    renderHistory();
    fillDiffSelects();
  }).catch(function () {});
}

function renderHistory() {
  var body = document.querySelector("#history tbody");
  body.textContent = "";
  if (!state.history.length) {
    var tr = el("tr");
    var td = el("td", "muted", T("history.empty"));
    td.colSpan = 5;
    tr.appendChild(td);
    body.appendChild(tr);
    return;
  }
  state.history.forEach(function (row) {
    var tr = el("tr");
    tr.appendChild(el("td", "mono", localTime(row.created)));
    tr.appendChild(el("td", "url-cell", (row.targets || []).join(", ")));
    var counts = row.counts || {};
    var badges = el("td");
    ["critical", "high", "medium", "low", "info"].forEach(function (sev) {
      if (counts[sev]) badges.appendChild(el("span", "sev sev-" + sev, sevLabel(sev) + " " + counts[sev]));
      if (counts[sev]) badges.appendChild(document.createTextNode(" "));
    });
    tr.appendChild(badges);
    tr.appendChild(el("td", "mono", (row.risk_score || 0).toFixed(1)));
    var actions = el("td");
    var open = el("button", "ghost", T("history.view"));
    open.addEventListener("click", function (event) {
      event.stopPropagation();
      openHistory(row.id);
    });
    actions.appendChild(open);
    tr.appendChild(actions);
    body.appendChild(tr);
  });
}

function openHistory(id) {
  if (state.timer || state.status.kind === "live") {
    pushLog("warn", "扫描进行中，完成后再查看历史记录");
    return;
  }
  api("/api/v1/history/" + id).then(function (row) {
    if (state.timer || state.status.kind === "live") return;
    state.jobId = id;
    state.reports = row.reports || [];
    state.results = row.detail || row.results || [];
    buildFindings();
    renderResults();
    show("results");
  }).catch(function (error) { flashHint("打开失败: " + error.message); });
}

function fillDiffSelects() {
  ["diff-base", "diff-cur"].forEach(function (id) {
    var select = $(id);
    var current = select.value;
    select.textContent = "";
    state.history.forEach(function (row) {
      var option = el("option", null, localTime(row.created).slice(0, 16) + " · " + (row.targets || []).join(","));
      option.value = row.id;
      select.appendChild(option);
    });
    if (current) select.value = current;
  });
  if (!state.history.length) {
    var placeholder = el("option", null, T("history.empty"));
    placeholder.value = "";
    $("diff-base").appendChild(placeholder);
    var placeholder2 = el("option", null, T("history.empty"));
    placeholder2.value = "";
    $("diff-cur").appendChild(placeholder2);
  }
}

function runDiff() {
  var baseline = $("diff-base").value;
  var current = $("diff-cur").value;
  if (!baseline || !current) { $("diff-out").textContent = T("diff.none"); return; }
  $("diff-out").textContent = T("diff.running");
  api("/api/v1/diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ baseline: baseline, current: current })
  }).then(function (data) {
    $("diff-out").textContent = data.markdown || JSON.stringify(data.json, null, 2);
  }).catch(function (error) {
    $("diff-out").textContent = T("diff.failed", { msg: error.message });
  });
}

/* ── checks ─────────────────────────────────────────────────────────── */
function ensureChecks() {
  if (state.checks.length) { renderChecks(); return Promise.resolve(); }
  return api("/api/v1/checks").then(function (data) {
    state.checks = data.checks || [];
    $("checks-sub").textContent = T("checks.count", { n: state.checks.length }) + " · " + T("checks.sub");
    renderChecks();
  }).catch(function () {});
}

function renderChecks() {
  var q = ($("check-search").value || "").toLowerCase();
  var signal = $("check-signal") ? $("check-signal").value : "";
  var list = $("check-list");
  list.textContent = "";
  state.checks.filter(function (check) {
    if (signal && (check.signal || "") !== signal) return false;
    if (!q) return true;
    var haystack = [check.id, check.name, check.name_zh, check.guard,
                    (check.tags || []).join(" "), check.severity_source, check.signal]
      .join(" ").toLowerCase();
    return haystack.indexOf(q) >= 0;
  }).forEach(function (check) {
    var row = el("div", "check-row" + (state.activeCheck === check.id ? " on" : ""));
    row.appendChild(el("span", "id", check.id));
    row.appendChild(el("span", null, localCheckName(check)));
    row.appendChild(el("span", "sev sev-" + check.severity, sevLabel(check.severity)));
    if (check.signal) row.appendChild(el("span", "chip", check.signal));
    row.addEventListener("click", function () {
      state.activeCheck = check.id;
      renderChecks();
      renderCheckDetail(check);
    });
    list.appendChild(row);
  });
}

function renderCheckDetail(check) {
  var box = $("check-detail");
  box.textContent = "";
  box.appendChild(el("h2", null, localCheckName(check)));
  var meta = el("div", "row wrap");
  meta.appendChild(el("span", "sev sev-" + check.severity, sevLabel(check.severity)));
  meta.appendChild(el("span", "chip", check.id));
  meta.appendChild(el("span", "chip", T("checks.cost", { n: check.cost })));
  if (check.aggressive) meta.appendChild(el("span", "chip", T("checks.aggressive")));
  if (check.severity_source) meta.appendChild(el("span", "chip", T("checks.source") + ": " + check.severity_source));
  if (check.signal) meta.appendChild(el("span", "chip", T("checks.signalKind") + ": " + check.signal));
  box.appendChild(meta);
  box.appendChild(el("h3", null, T("checks.summary")));
  box.appendChild(el("p", null, check.summary || "—"));
  box.appendChild(el("h3", null, T("checks.fix")));
  box.appendChild(el("p", "muted", check.remediation || "—"));
  box.appendChild(el("h3", null, T("checks.tags")));
  box.appendChild(el("p", "muted", (check.tags || []).join(" · ") + (check.cwe && check.cwe.length ? " · " + check.cwe.join(" ") : "")));
}

/* ── boot ───────────────────────────────────────────────────────────── */
function boot() {
  api("/api/v1/meta").then(function (meta) {
    $("version").textContent = "v" + meta.version;
    $("checks-sub").textContent = meta.checks + " 项检查";
    setStatus("", "status.idle");
  }).catch(function () { setStatus("bad", "status.offline"); });

  document.querySelectorAll(".nav").forEach(function (button) {
    button.addEventListener("click", function () { show(button.dataset.view); });
  });
  document.querySelectorAll(".chip.profile").forEach(function (chip) {
    chip.addEventListener("click", function () {
      applyProfile(chip.dataset.profile);
    });
  });
  // Hand-tuning any numeric field means the run is no longer the preset.
  ["concurrency", "rate", "max_pages", "max_depth", "max_requests"].forEach(function (id) {
    $(id).addEventListener("input", function () {
      if (state.profile !== "custom") applyProfile("custom");
    });
  });
  $("toggle-advanced").addEventListener("click", function () {
    var box = $("advanced");
    box.hidden = !box.hidden;
    setAdvancedLabel();
  });
  $("start").addEventListener("click", startScan);
  $("cancel").addEventListener("click", cancelScan);
  $("targets").addEventListener("keydown", function (event) {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) startScan();
  });
  document.querySelectorAll("#sev-filter .chip").forEach(function (chip) {
    chip.addEventListener("click", function () {
      document.querySelectorAll("#sev-filter .chip").forEach(function (other) { other.classList.remove("on"); });
      chip.classList.add("on");
      state.filter.sev = chip.dataset.sev;
      renderTable();
    });
  });
  $("conf-filter").addEventListener("change", function () {
    state.filter.conf = this.value;
    renderTable();
  });
  $("tag-filter").addEventListener("change", function () {
    state.filter.tag = this.value;
    renderTable();
  });
  $("search").addEventListener("input", function () {
    state.filter.q = this.value;
    renderTable();
  });
  $("check-search").addEventListener("input", renderChecks);
  if ($("check-signal")) $("check-signal").addEventListener("change", renderChecks);
  $("diff-run").addEventListener("click", runDiff);
  var aggRun = $("agg-run");
  if (aggRun) aggRun.addEventListener("click", function () {
    var box = $("agg");
    var groups = {};
    filtered().forEach(function (f) {
      var key = f.check;
      if (!groups[key]) groups[key] = { check: key, severity: f.severity, count: 0, title: f.title };
      groups[key].count += 1;
    });
    var keys = Object.keys(groups).sort(function (a, b) { return groups[b].count - groups[a].count; });
    box.textContent = "";
    keys.forEach(function (key) {
      var g = groups[key];
      var row = el("div", "agg-row");
      row.appendChild(el("span", "sev sev-" + g.severity, g.check));
      row.appendChild(el("span", null, g.title));
      row.appendChild(el("span", "chip", "×" + g.count));
      box.appendChild(row);
    });
    box.hidden = keys.length === 0;
  });
  var csvBtn = $("csv-export");
  if (csvBtn) csvBtn.addEventListener("click", function () {
    var rows = [["severity", "check", "confidence", "title", "url"]];
    filtered().forEach(function (f) {
      rows.push([f.severity, f.check, f.confidence, f.title, f.url]);
    });
    var csv = rows.map(function (row) {
      return row.map(function (cell) {
        return '"' + String(cell == null ? "" : cell).replace(/"/g, '""') + '"';
      }).join(",");
    }).join("\r\n");
    var blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    var link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "lowhunt-findings.csv";
    link.click();
  });

  var aiRun = $("ai-run");
  if (aiRun) aiRun.addEventListener("click", function () {
    var model = $("ai-model").value;
    if (!model) { $("ai-out").textContent = T("ai.noModel"); return; }
    $("ai-out").textContent = T("ai.running");
    api("/api/v1/triage", { method: "POST", headers: { "Content-Type": "application/json" },
                            body: JSON.stringify({ model: model, lang: uiLang() }) })
      .then(function (data) { $("ai-out").textContent = data.summary; })
      .catch(function (error) { $("ai-out").textContent = String(error.message || error); });
  });
  var aiSelect = $("ai-model");
  if (aiSelect) api("/api/v1/models").then(function (data) {
    (data.models || []).forEach(function (name) {
      var option = document.createElement("option");
      option.value = name; option.textContent = name;
      aiSelect.appendChild(option);
    });
    if (!aiSelect.options.length) {
      var option = document.createElement("option");
      option.value = ""; option.textContent = T("ai.noModel");
      aiSelect.appendChild(option);
    }
  }).catch(function () {});

  $("drawer-close").addEventListener("click", function () { $("drawer").hidden = true; });

  // the last mile of triage: a command you can paste, and the report in a tab
  var reproBtn = $("repro-btn");
  if (reproBtn) reproBtn.addEventListener("click", function () {
    var finding = state.currentFinding;
    if (!finding || !state.jobId) return;
    var index = typeof finding._reproIndex === "number" ? finding._reproIndex : 0;
    api("/api/v1/repro/" + state.jobId + "?i=" + index).then(function (data) {
      $("drawer-repro").textContent = data.command + (data.note ? "\n\n# " + data.note : "");
    }).catch(function () { $("drawer-repro").textContent = T("drawer.reproFail"); });
  });
  var copyBtn = $("repro-copy");
  if (copyBtn) copyBtn.addEventListener("click", function () {
    var text = $("drawer-repro").textContent;
    if (!text || text === "—") return;
    var feedback = function (key) {
      copyBtn.textContent = T(key);
      setTimeout(function () { copyBtn.textContent = T("drawer.copy"); }, 1500);
    };
    var legacyCopy = function () {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (error) { ok = false; }
      document.body.removeChild(area);
      return ok;
    };
    /* clipboard.writeText rejects when the tab is not focused; without a catch
       that surfaced as an uncaught rejection in the console. */
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () {
        feedback("drawer.copied");
      }).catch(function () {
        feedback(legacyCopy() ? "drawer.copied" : "drawer.copyFail");
      });
    } else {
      feedback(legacyCopy() ? "drawer.copied" : "drawer.copyFail");
    }
  });
  var explainBtn = $("explain-btn");
  if (explainBtn) explainBtn.addEventListener("click", function () {
    var model = $("ai-model") ? $("ai-model").value : "";
    if (!model || !state.jobId || !state.currentFinding) return;
    var index = typeof state.currentFinding._reproIndex === "number"
      ? state.currentFinding._reproIndex : 0;
    $("drawer-repro").textContent = T("ai.running");
    api("/api/v1/explain", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model: model, job: state.jobId, index: index,
                               lang: uiLang() }) })
      .then(function (data) { $("drawer-repro").textContent = data.explanation; })
      .catch(function (error) { $("drawer-repro").textContent = String(error.message || error); });
  });

  var openBtn = $("open-report");
  if (openBtn) openBtn.addEventListener("click", function () {
    if (!state.jobId) return;
    var suffix = API_TOKEN ? "&token=" + encodeURIComponent(API_TOKEN) : "";
    window.open("/api/v1/report/" + state.jobId + "?fmt=html" + suffix, "_blank");
  });
  $("drawer").addEventListener("click", function (event) {
    if (event.target === this) this.hidden = true;
  });
  document.addEventListener("keydown", function (event) {
    if (event.target && ["INPUT", "TEXTAREA", "SELECT"].indexOf(event.target.tagName) >= 0) return;
    var map = { g: "scan", r: "results", h: "history", c: "checks", d: "diff" };
    if (map[event.key]) show(map[event.key]);
    if (event.key === "Escape") $("drawer").hidden = true;
  });

  /* Language switch re-renders dynamic content; the static chrome is handled
     by LH_APPLY() in i18n.js. */
  window.LH_ON_LANG = function () {
    if (state.status) setStatus(state.status.kind, state.status.key);
    if (state.findings.length) renderResults();
    renderHistory();
    fillDiffSelects();
    setAdvancedLabel();
    if (state.checks.length) {
      $("checks-sub").textContent = T("checks.count", { n: state.checks.length }) + " · " + T("checks.sub");
      renderChecks();
    }
    if (state.activeCheck) {
      var active = state.checks.filter(function (c) { return c.id === state.activeCheck; })[0];
      if (active) renderCheckDetail(active);
    }
  };

  applyProfile("standard");
  setAdvancedLabel();
  var initial = location.hash.slice(1);
  show(VIEWS.indexOf(initial) >= 0 ? initial : "scan", true);
  if (VIEWS.indexOf(initial) < 0) location.hash = "scan";
  window.addEventListener("hashchange", function () {
    var view = location.hash.slice(1);
    if (VIEWS.indexOf(view) >= 0) show(view, true);
  });
  loadHistory();
}

document.addEventListener("DOMContentLoaded", boot);
