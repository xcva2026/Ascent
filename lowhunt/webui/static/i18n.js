/* UI strings for the console. Three locales, flat keys, no build step.
   Finding titles stay in the language of the check catalogue (English ids and
   titles); this file only translates the chrome around them. */
"use strict";

window.LH_I18N = {
  zh: {
    "app.title": "LOWHUNT · 控制台",
    "nav.scan": "扫描", "nav.results": "结果", "nav.history": "历史",
    "nav.checks": "检查库", "nav.diff": "差分",
    "status.idle": "空闲", "status.running": "扫描中", "status.done": "完成",
    "status.stopped": "已停止", "status.error": "出错", "status.starting": "启动中…",
    "status.offline": "离线",
    "scan.title": "扫描", "scan.sub": "粘网址，回车开始。命令全部在后端执行，这里只发请求。",
    "scan.targets": "目标", "scan.targetsHint": "一行一个，自动补 https://",
    "scan.profile": "档位", "scan.quick": "快速", "scan.standard": "标准",
    "scan.deep": "深度", "scan.custom": "自定义", "scan.advanced": "高级参数 ▾",
    "scan.advancedClose": "收起参数 ▴",
    "scan.concurrency": "并发", "scan.rate": "速率 req/s", "scan.pages": "最大页面",
    "scan.depth": "最大深度", "scan.severity": "最低严重度", "scan.budget": "请求预算",
    "scan.cookie": "Cookie", "scan.headers": "请求头",
    "scan.auth": "登录（可选，填了就会先登录再扫）",
    "scan.loginUrl": "登录地址", "scan.user": "账号", "scan.pass": "密码",
    "scan.marker": "成功标记", "scan.protected": "受保护路径",
    "scan.verify": "校验证书", "scan.aggressive": "主动验证（PUT/DELETE）",
    "scan.evidence": "报告带证据", "scan.robots": "遵守 robots",
    "scan.start": "启动扫描", "scan.stop": "停止",
    "scan.hint": "只扫你自己拥有或获准测试的资产",
    "scan.noTarget": "先填目标",
    "live.pages": "页面", "live.requests": "请求", "live.findings": "发现", "live.errors": "检查错误",
    "results.title": "结果", "results.empty": "还没有扫描结果。", "results.count": "共 {n} 条",
    "results.all": "全部", "results.critical": "严重", "results.high": "高危",
    "results.medium": "中危", "results.low": "低危", "results.info": "提示",
    "results.confAll": "全部可信度", "results.confirmed": "已确认",
    "results.firm": "较可信", "results.tentative": "待核实",
    "results.tagAll": "全部类型", "results.search": "搜索标题 / URL / 检查号",
    "results.colSeverity": "严重度", "results.colCheck": "检查",
    "results.colTitle": "标题", "results.colUrl": "URL", "results.colConf": "可信度",
    "results.noMatch": "没有匹配的结果", "results.reports": "报告：", "results.noReports": "报告文件：无",
    "results.alert": "高危命中 {n} 条", "results.alertHint": " · 先处理这一档：SQL 注入、文件包含、模板注入、SSRF、源码/数据库暴露。点行看证据。",
    "results.grade": "评级 {score}/100", "results.endpoints": "{n} 个端点",
    "results.params": "{n} 个参数", "results.stack": "技术栈",
    "ai.title": "本地 AI 摘要（Ollama）", "ai.run": "生成摘要",
    "ai.hint": "只在本机运行，报告不会外传", "ai.noModel": "未检测到本地模型，先启动 Ollama",
    "ai.running": "生成中…",
    "tools.agg": "按检查聚合", "tools.csv": "导出 CSV", "tools.hint": "作用于当前筛选结果",
    "history.title": "历史", "history.sub": "记录保存在 reports/ui/history.json，重启不丢。",
    "history.colTime": "时间", "history.colTarget": "目标", "history.colFindings": "结果",
    "history.colRisk": "风险", "history.view": "查看", "history.empty": "还没有历史记录。扫一次就会出现。",
    "checks.title": "检查库", "checks.sub": "点一条看判定与修复建议",
    "checks.search": "搜索检查号 / 名称 / 标签", "checks.pick": "选一条检查看详情。",
    "checks.cost": "约 {n} 次请求", "checks.aggressive": "主动验证", "checks.count": "{n} 项检查",
    "checks.source": "来源", "checks.signalKind": "信号", "checks.allSignals": "全部信号",
    "checks.summary": "说明", "checks.fix": "修复建议", "checks.tags": "分类",
    "diff.title": "差分", "diff.sub": "按结构指纹对比两次扫描：新增 / 已修复 / 仍在。",
    "diff.base": "基线", "diff.current": "当前", "diff.run": "对比",
    "diff.empty": "选择两次扫描后点对比。", "diff.none": "需要两次扫描记录。",
    "diff.running": "对比中…", "diff.failed": "对比失败: {msg}",
    "drawer.close": "关闭 ✕", "drawer.fix": "修复建议", "drawer.evidence": "证据",
    "drawer.none": "—", "drawer.noEvidence": "（未保留证据，可能关闭了证据开关）",
    "drawer.repro": "复现命令", "drawer.getRepro": "生成 curl", "drawer.copy": "复制",
    "drawer.copied": "已复制", "drawer.copyFail": "复制失败，请手动复制", "drawer.reproFail": "无法生成复现命令",
    "drawer.openReport": "打开 HTML 报告", "drawer.explain": "AI 解释这条",
    "rail.keys": "快捷键", "lang.label": "语言"
  },
  en: {
    "app.title": "LOWHUNT · console",
    "nav.scan": "Scan", "nav.results": "Results", "nav.history": "History",
    "nav.checks": "Checks", "nav.diff": "Diff",
    "status.idle": "idle", "status.running": "scanning", "status.done": "done",
    "status.stopped": "stopped", "status.error": "error", "status.starting": "starting…",
    "status.offline": "offline",
    "scan.title": "Scan", "scan.sub": "Paste a URL and press start. Commands run in the backend; this page only sends JSON.",
    "scan.targets": "Targets", "scan.targetsHint": "one per line, https:// is added",
    "scan.profile": "Profile", "scan.quick": "Quick", "scan.standard": "Standard",
    "scan.deep": "Deep", "scan.custom": "Custom", "scan.advanced": "Advanced ▾",
    "scan.advancedClose": "Hide ▴",
    "scan.concurrency": "Concurrency", "scan.rate": "Rate req/s", "scan.pages": "Max pages",
    "scan.depth": "Max depth", "scan.severity": "Min severity", "scan.budget": "Request budget",
    "scan.cookie": "Cookie", "scan.headers": "Headers",
    "scan.auth": "Login (optional — signs in before scanning)",
    "scan.loginUrl": "Login URL", "scan.user": "Username", "scan.pass": "Password",
    "scan.marker": "Success marker", "scan.protected": "Protected paths",
    "scan.verify": "Verify TLS", "scan.aggressive": "Active probes (PUT/DELETE)",
    "scan.evidence": "Include evidence", "scan.robots": "Respect robots",
    "scan.start": "Start scan", "scan.stop": "Stop",
    "scan.hint": "Only scan assets you own or are allowed to test",
    "scan.noTarget": "Enter a target first",
    "live.pages": "pages", "live.requests": "requests", "live.findings": "findings", "live.errors": "check errors",
    "results.title": "Results", "results.empty": "No results yet.", "results.count": "{n} finding(s)",
    "results.all": "All", "results.critical": "Critical", "results.high": "High",
    "results.medium": "Medium", "results.low": "Low", "results.info": "Info",
    "results.confAll": "Any confidence", "results.confirmed": "Confirmed",
    "results.firm": "Firm", "results.tentative": "Tentative",
    "results.tagAll": "Any type", "results.search": "Search title / URL / check id",
    "results.colSeverity": "Severity", "results.colCheck": "Check",
    "results.colTitle": "Title", "results.colUrl": "URL", "results.colConf": "Confidence",
    "results.noMatch": "Nothing matches", "results.reports": "Reports: ", "results.noReports": "No report files",
    "results.alert": "{n} high-severity finding(s)", "results.alertHint": " · fix these first: SQLi, LFI, SSTI, SSRF, source/dump exposure. Click a row for evidence.",
    "results.grade": "grade {score}/100", "results.endpoints": "{n} endpoints",
    "results.params": "{n} params", "results.stack": "Stack",
    "ai.title": "Local AI summary (Ollama)", "ai.run": "Summarise",
    "ai.hint": "Runs locally; the report never leaves this machine",
    "ai.noModel": "No local model found — start Ollama first", "ai.running": "Running…",
    "tools.agg": "Group by check", "tools.csv": "Export CSV", "tools.hint": "applies to the current filter",
    "history.title": "History", "history.sub": "Stored in reports/ui/history.json and survives restarts.",
    "history.colTime": "Time", "history.colTarget": "Target", "history.colFindings": "Findings",
    "history.colRisk": "Risk", "history.view": "Open", "history.empty": "No runs yet.",
    "checks.title": "Checks", "checks.sub": "Pick one to see the rule and the fix",
    "checks.search": "Search id / name / tag", "checks.pick": "Select a check.",
    "checks.cost": "~{n} request(s)", "checks.aggressive": "active probe", "checks.count": "{n} checks",
    "checks.source": "source", "checks.signalKind": "signal", "checks.allSignals": "every signal",
    "checks.summary": "Rule", "checks.fix": "Remediation", "checks.tags": "Tags",
    "diff.title": "Diff", "diff.sub": "Compare two runs by structural fingerprint: new / resolved / persisting.",
    "diff.base": "Baseline", "diff.current": "Current", "diff.run": "Compare",
    "diff.empty": "Pick two runs and compare.", "diff.none": "Two stored runs are required.",
    "diff.running": "Comparing…", "diff.failed": "Diff failed: {msg}",
    "drawer.close": "Close ✕", "drawer.fix": "Remediation", "drawer.evidence": "Evidence",
    "drawer.none": "—", "drawer.noEvidence": "(evidence not kept — it may be disabled)",
    "drawer.repro": "Reproduce", "drawer.getRepro": "Build curl", "drawer.copy": "Copy",
    "drawer.copied": "Copied", "drawer.copyFail": "Copy failed \u2014 copy manually", "drawer.reproFail": "Could not build a repro command",
    "drawer.openReport": "Open HTML report", "drawer.explain": "Explain with AI",
    "rail.keys": "Keys", "lang.label": "Language"
  },
  ja: {
    "app.title": "LOWHUNT · コンソール",
    "nav.scan": "スキャン", "nav.results": "結果", "nav.history": "履歴",
    "nav.checks": "チェック", "nav.diff": "差分",
    "status.idle": "待機", "status.running": "スキャン中", "status.done": "完了",
    "status.stopped": "停止", "status.error": "エラー", "status.starting": "起動中…",
    "status.offline": "オフライン",
    "scan.title": "スキャン", "scan.sub": "URL を貼って開始。コマンドはすべてバックエンドで実行されます。",
    "scan.targets": "対象", "scan.targetsHint": "1 行に 1 つ、https:// は自動補完",
    "scan.profile": "プリセット", "scan.quick": "高速", "scan.standard": "標準",
    "scan.deep": "詳細", "scan.custom": "カスタム", "scan.advanced": "詳細設定 ▾",
    "scan.advancedClose": "閉じる ▴",
    "scan.concurrency": "並列数", "scan.rate": "レート req/s", "scan.pages": "最大ページ",
    "scan.depth": "最大深度", "scan.severity": "最低深刻度", "scan.budget": "リクエスト上限",
    "scan.cookie": "Cookie", "scan.headers": "ヘッダー",
    "scan.auth": "ログイン（任意：入力すると先にログインしてからスキャン）",
    "scan.loginUrl": "ログイン URL", "scan.user": "ユーザー名", "scan.pass": "パスワード",
    "scan.marker": "成功マーカー", "scan.protected": "保護パス",
    "scan.verify": "証明書を検証", "scan.aggressive": "能動プローブ（PUT/DELETE）",
    "scan.evidence": "証拠を含める", "scan.robots": "robots を尊重",
    "scan.start": "スキャン開始", "scan.stop": "停止",
    "scan.hint": "自分が所有、または許可された対象のみ",
    "scan.noTarget": "対象を入力してください",
    "live.pages": "ページ", "live.requests": "リクエスト", "live.findings": "検出", "live.errors": "チェックエラー",
    "results.title": "結果", "results.empty": "まだ結果がありません。", "results.count": "{n} 件",
    "results.all": "すべて", "results.critical": "重大", "results.high": "高",
    "results.medium": "中", "results.low": "低", "results.info": "情報",
    "results.confAll": "信頼度すべて", "results.confirmed": "確認済み",
    "results.firm": "ほぼ確実", "results.tentative": "要確認",
    "results.tagAll": "種類すべて", "results.search": "タイトル / URL / ID を検索",
    "results.colSeverity": "深刻度", "results.colCheck": "チェック",
    "results.colTitle": "タイトル", "results.colUrl": "URL", "results.colConf": "信頼度",
    "results.noMatch": "該当なし", "results.reports": "レポート: ", "results.noReports": "レポートなし",
    "results.alert": "高リスク {n} 件", "results.alertHint": " · まずこれら: SQLi、LFI、SSTI、SSRF、ソース/ダンプ露出。行をクリックで証拠。",
    "results.grade": "評価 {score}/100", "results.endpoints": "{n} エンドポイント",
    "results.params": "{n} パラメータ", "results.stack": "技術",
    "ai.title": "ローカル AI 要約（Ollama）", "ai.run": "要約を生成",
    "ai.hint": "このマシン内で実行。レポートは外部に送られません",
    "ai.noModel": "ローカルモデルが見つかりません（先に Ollama を起動）", "ai.running": "生成中…",
    "tools.agg": "チェック別に集計", "tools.csv": "CSV を書き出す", "tools.hint": "現在の絞り込み結果に適用",
    "history.title": "履歴", "history.sub": "reports/ui/history.json に保存され、再起動後も残ります。",
    "history.colTime": "時刻", "history.colTarget": "対象", "history.colFindings": "結果",
    "history.colRisk": "リスク", "history.view": "開く", "history.empty": "まだ履歴がありません。",
    "checks.title": "チェック", "checks.sub": "1 つ選ぶと判定と修正案を表示",
    "checks.search": "ID / 名前 / タグで検索", "checks.pick": "チェックを選択してください。",
    "checks.cost": "約 {n} リクエスト", "checks.aggressive": "能動プローブ", "checks.count": "{n} 件",
    "checks.source": "由来", "checks.signalKind": "シグナル", "checks.allSignals": "すべて",
    "checks.summary": "判定", "checks.fix": "修正案", "checks.tags": "分類",
    "diff.title": "差分", "diff.sub": "構造フィンガープリントで 2 回のスキャンを比較。",
    "diff.base": "基準", "diff.current": "現在", "diff.run": "比較",
    "diff.empty": "2 回分を選んで比較してください。", "diff.none": "2 件の履歴が必要です。",
    "diff.running": "比較中…", "diff.failed": "比較に失敗: {msg}",
    "drawer.close": "閉じる ✕", "drawer.fix": "修正案", "drawer.evidence": "証拠",
    "drawer.none": "—", "drawer.noEvidence": "（証拠は保存されていません）",
    "drawer.repro": "再現コマンド", "drawer.getRepro": "curl を生成", "drawer.copy": "コピー",
    "drawer.copied": "コピー済み", "drawer.copyFail": "コピーに失敗しました（手動でコピー）", "drawer.reproFail": "再現コマンドを生成できません",
    "drawer.openReport": "HTML レポートを開く", "drawer.explain": "AI で解説",
    "rail.keys": "ショートカット", "lang.label": "言語"
  }
};

(function () {
  var STORAGE = "lowhunt.lang";
  var lang = localStorage.getItem(STORAGE);
  if (!lang || !window.LH_I18N[lang]) {
    var nav = (navigator.language || "zh").toLowerCase();
    lang = nav.indexOf("ja") === 0 ? "ja" : (nav.indexOf("zh") === 0 ? "zh" : "en");
  }
  window.LH_LANG = lang;

  window.LH_T = function (key, params) {
    var table = window.LH_I18N[window.LH_LANG] || window.LH_I18N.zh;
    var text = table[key];
    if (text === undefined) text = (window.LH_I18N.zh[key] || key);
    if (params) {
      Object.keys(params).forEach(function (name) {
        text = text.split("{" + name + "}").join(String(params[name]));
      });
    }
    return text;
  };

  window.LH_APPLY = function () {
    document.documentElement.lang = window.LH_LANG === "zh" ? "zh-CN" : window.LH_LANG;
    document.title = window.LH_T("app.title");
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      node.textContent = window.LH_T(node.dataset.i18n);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach(function (node) {
      node.placeholder = window.LH_T(node.dataset.i18nPlaceholder);
    });
    var select = document.getElementById("lang-select");
    if (select) select.value = window.LH_LANG;
    if (window.LH_ON_LANG) window.LH_ON_LANG();
  };

  window.LH_SET_LANG = function (next) {
    if (!window.LH_I18N[next]) return;
    window.LH_LANG = next;
    localStorage.setItem(STORAGE, next);
    window.LH_APPLY();
  };

  window.addEventListener("DOMContentLoaded", function () {
    var select = document.getElementById("lang-select");
    if (select) {
      select.addEventListener("change", function () { window.LH_SET_LANG(this.value); });
    }
    window.LH_APPLY();
  });
})();
