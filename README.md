# Ascent-1.0.0-b3-Pro

[![lab](https://github.com/xcva2026/Ascent/actions/workflows/lab.yml/badge.svg)](https://github.com/xcva2026/Ascent/actions/workflows/lab.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)

一个异步、插件化的 Web 暴露面扫描器：把散落在配置、协议、客户端和部署层面的风险收进同一份可复核的报告。结论不停留在口头，每条发现都带可回放的请求/响应证据，并能按证明强度、置信度与修复优先级排序。

Ascent-b3 is an async, plugin-driven web exposure scanner. Findings carry replayable request/response evidence, are ranked by proof strength, confidence and fix priority, and can be exported as JSON, SARIF, HTML, Markdown, CSV, JUnit or PDF. Optional local AI triage (Ollama), an MCP server for AI agents, compliance mapping and a baseline workflow are included; the scanner works without any of them.

命令行入口为 `lowhunt`。

## 1.0.0-b3-Pro 带来了什么

- **更宽的检测面**——在原有检查体系上补齐 API、客户端与服务端深度规则：OAuth 流程、GraphQL 批处理与 GET 变更、HTTP 方法覆盖、Content-Type 解析差异、反向标签劫持、DOM clobbering、CSP nonce 复用、登录限流与用户枚举、目录列举等；同时覆盖 Ollama、Open WebUI、Gradio、Streamlit、LiteLLM、MCP 端点与常见向量库等 AI 基础设施暴露面，以及 MTA-STS / TLS-RPT / DKIM 等邮件认证缺口。
- **证据分级与收窄**——每条发现带置信度与证明级别（fingerprint / differential / confirmed），可用 `--min-confidence` / `--min-proof` 把报告收窄到「响应本身已证明」的那部分；JSON 报告附 `verdicts` 汇总。
- **修复闭环**——所有报告开头是 **Fix first** 排序：按严重度、置信度、证明级别与常被利用的弱点类综合给出优先级，每条附理由，算式可手算复核；`lowhunt report` 可对已保存的 JSON 离线重渲染为 HTML / Markdown / SARIF / CSV / JUnit / PDF。
- **回归与治理**——本地历史库、`lowhunt diff`、带过期时间的基线（过期后自动失效并提示复核）、WSTG / CWE / OWASP 合规映射与修复建议覆盖率，以及从真实 TLS 握手导出的 CycloneDX CBOM。
- **侵入性可控**——`passive / safe / intrusive / dangerous` 四级阶梯；MCP 服务器默认封顶 `safe`、`standard` 档位与回环目标；命名账号只暴露账号名，口令留在服务端环境变量里。
- **本地 AI 可选**——本机 Ollama 提供摘要、解释与裁决，生成长度有上限，不会让一个小模型把服务卡死；附带一套标注评测集校验判定质量。不装 AI 不影响任何扫描功能。
- **可交互的控制台**——`lowhunt ui` 提供扫描、进度、结果筛选、按检查聚合、抽屉证据与复现命令、历史、差分、检查库、导出 CSV、AI 摘要，界面中英日三语。
- **更稳的工程底座**——限速与并发、断点续跑（`--deadline` / `--resume`）、浏览器渲染抓取（`--render`）、Windows 日志降噪、发布包校验和，以及仓库自带的召回门禁、误报回归语料和黄金集，改检查不会悄悄改坏覆盖。

## 教程

第一次用？照 [docs/usage.md](docs/usage.md) 走一遍，五分钟出第一份报告。最短路径：

```bash
# 终端 A：仓库自带的演示靶场，只监听本机
python examples/vulnerable_site.py --port 8900

# 终端 B：扫一次，报告写到 reports/demo
python -m lowhunt scan -u http://127.0.0.1:8900 --profile quick -o reports/demo
```

随后可以打开本地控制台，或换格式、做对比、生成修复优先级：

```bash
python -m lowhunt ui --no-open --port 8808
lowhunt report reports/demo/*.json --format html,markdown,sarif,pdf -o reports/out
lowhunt diff reports/old.json reports/new.json --fail-on-new medium
```

更完整的档位选择、登录态、代理、CI 集成、合规与基线用法见 [docs/usage.md](docs/usage.md)。

## 安装

需要 Python 3.10+。

```bash
pip install .
# 开发时可以用可编辑安装
pip install -e .
# 需要 MCP 或靶场校验时
pip install '.[mcp]'
```

安装后可以直接用 `lowhunt` 命令。不安装也能在仓库根目录直接跑，但要先装运行时依赖（`pip install httpx rich PyYAML`，或直接 `pip install .`）：

```bash
python run.py --version
python run.py                 # 自带靶场 + 一次扫描
```

从发布页下载的源码包请用同目录的 `SHA256SUMS` 校验一次再解压使用。

## 常用命令

```bash
lowhunt scan -u https://target --profile quick -o reports/site
lowhunt scan -u https://target --profile full -o reports/site
lowhunt scan -u https://target --profile quick --format sarif,json --min-severity low --fail-on medium
lowhunt scan -f targets.txt --concurrency 8 --rate 20 -o reports/batch
lowhunt scan -u https://target --max-pages 14 --max-depth 3
lowhunt list-checks
lowhunt explain LH-COR-001
lowhunt formats
lowhunt doctor
lowhunt scan -u URL --tags cors,headers
lowhunt scan -u URL --check LH-FIL-001
lowhunt diff reports/old.json reports/new.json --fail-on-new medium
lowhunt report reports/scan.json --format html,markdown,sarif,pdf -o reports/out
lowhunt scan -u URL --min-confidence confirmed --min-proof differential
lowhunt init-config > lowhunt.yaml
```

## 更多命令

```bash
lowhunt rules --count
lowhunt fields
lowhunt footprint -r report.json
lowhunt shot -u https://site -o page.png
lowhunt subdomains -d example.com
lowhunt pack -r report.json -o evidence/
lowhunt apk -f some.apk
lowhunt cve --tech tomcat/7.0
lowhunt service -u 127.0.0.1:6379
lowhunt ports -u example.com
lowhunt audit -f notes.txt
lowhunt ask -r report.json -q "which finding should I fix first?"
lowhunt payloads --family ssti
lowhunt mine -u https://site
lowhunt triage -r report.json
lowhunt proof reports/
lowhunt rulehealth reports/
lowhunt history
python -m lowhunt scan -u https://spa.example --render --profile quick
python -m lowhunt ui --no-open --port 8808
lowhunt desktop
lowhunt mcp --allow-target '*.staging.example.com'
```

带 `examples/` 路径的示例需要在仓库根目录下执行。

## 给 AI agent

`lowhunt mcp` 通过 Model Context Protocol 把扫描器交给 Claude Code、Cursor 这类 AI agent：agent 能列检查、解释检查、跑一次扫描，再用 `get_results` / `get_finding` 翻看结果与证据。

```bash
pip install 'ascent-b3[mcp]'
claude mcp add lowhunt -- lowhunt mcp --allow-target '*.staging.example.com'
```

四条硬栏杆在服务启动时定死，agent 自己改不了：**没有 `--allow-target` 时只许扫本机回环**（127.0.0.1 / localhost）；**`--max-profile`（默认 `standard`）**封顶档位；**`--max-safety-level`（默认 `safe`）**挡住侵入性检查；**`--max-pages-cap`** 限制抓取页数。目标白名单之外的请求会被拒绝并说明原因。

需要登录态时，用 `--accounts` 指定一份账号配置：agent 只传账号名，口令留在服务端环境变量里，账号还绑定允许使用的主机，任何工具都不会把口令回给 agent。

```yaml
# accounts.yaml
accounts:
  - name: alice
    username: alice
    password_env: ALICE_PASSWORD
    hosts: [app.staging.example.com]
    login_url: /login
    success_marker: Signed in
```

## GitHub Action

仓库自带一个复合 Action，可直接在流水线里扫描并上传 SARIF：

```yaml
- uses: xcva2026/Ascent@main
  with:
    target: https://staging.example.com
    profile: quick
    fail-on: high
    safety-level: safe
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: lowhunt-report
```

`--fail-on` 决定退出码，`--min-confidence` / `--min-proof` 可以把报告收窄到「响应本身已证明」的那部分发现。

## 合规、基线与安全边界

```bash
lowhunt compliance reports/lowhunt-....json     # WSTG / CWE / OWASP 汇总
lowhunt scan -u https://site --compliance        # 扫描时顺带产出合规摘要
lowhunt baseline create reports/....json -o baseline.json --ttl-days 30
lowhunt scan -u https://site --baseline baseline.json
lowhunt baseline check reports/....json --baseline baseline.json --fail-on-new medium
lowhunt safety                                   # 侵入性四级阶梯
lowhunt scan -u https://site --safety-level passive
lowhunt cbom https://site                        # CycloneDX CBOM
```

基线里的每条忽略规则都有过期时间；过期后不再抑制，并明确提示复核。

## 配置

```bash
lowhunt init-config > lowhunt.yaml
```

Windows PowerShell 的 `>` 重定向默认写出 UTF-16，配置加载会报编码错误；在 PowerShell 下请改用 `lowhunt init-config | Out-File -Encoding utf8 lowhunt.yaml`，并确保文件是 UTF-8 编码。

生成的 `lowhunt.yaml` 可以改并发、限速、抓取范围、检查过滤、输出格式等（未列出的开关也有默认值）；同目录下的 `lowhunt.yaml`（或 `lowhunt.yml` / `.lowhunt.yaml`）会在扫描时自动读取，不写配置也能跑。

## 注意事项

- **只扫描你有授权的目标**。这是负责人的底线，不是免责声明。`exploit` 类动作默认 dry-run，需要显式 `own_target` 才会发送；生产环境建议先 `--safety-level passive` 或 `safe`。
- **控制请求强度**。对真实站点默认就有限速与页数上限；批量任务用 `--concurrency` / `--rate` / `--max-pages` / `--deadline` 自己再收一档，别让扫描器把对方打挂。
- **报告与证据包属于敏感文件**。里面的请求/响应可能包含 Cookie、令牌、内网地址和业务数据；发出去之前确认脱敏与流转范围。
- **基线会过期**。默认 30 天，过期后恢复告警并提示复核；别把基线当成永久免死金牌。
- **本地 AI 需要自己装 Ollama**，默认模型按需在命令行指定；小模型可能慢或答非所问，结果只作参考，最终由人判断。
- **浏览器相关功能需要本机有 Chrome/Edge**：`--render`、`report --format pdf`、`shot`；没有浏览器时 `--render` 会退回普通抓取，PDF 会明确报错。
- **`--transport go` 需要自行编译 Go 侧车**，源码包不含预编译二进制。
- **本地库位置**：源码运行时在 `reports/lowhunt.db`，安装后在 `~/.lowhunt/reports/lowhunt.db`，可用环境变量 `LOWHUNT_HOME` 改位置。
- **误报与漏报都请复核**。扫描器给的是线索与证据，不是判决书；遇到可疑结论用 `--check` 单测、`lowhunt proof` 或报告里的复现命令验证。
- **Windows 日志**：已过滤连接关闭期的噪声异常；如果你自己写脚本调用引擎，事件循环异常处理器由引擎装好即可。
- **版本号说明**：发布名是 `1.0.0-b3-Pro`，Python 包元数据按 PEP 440 记录为 `1.0.0b3+pro`，两者是同一个版本。

## 许可

MIT。见 `LICENSE`。
