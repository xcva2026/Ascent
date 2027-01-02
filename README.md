# Ascent-1.0.0-b3

[![lab](https://github.com/xcva2026/Ascent/actions/workflows/lab.yml/badge.svg)](https://github.com/xcva2026/Ascent/actions/workflows/lab.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)

一个异步、插件化的 Web 暴露面扫描器，盯的是配置错误、信息泄露、缺失的安全控制这一档问题。结论不停留在口头：每一条都附上可复现的请求/响应证据。

**亮点：**

- **双层检查体系**——数百条手写检查叠在一个大型精选目录之上，从响应头、TLS 到 JWT 的常见暴露面都有人盯
- **多格式报告**——一次扫描同时产出 JSON / SARIF / HTML / Markdown，中文标题可开
- **离线重渲染**——`lowhunt report` 从已保存的 JSON 重新产出任意格式，并按严重度、置信度、证明级别过滤
- **大目标友好**——限速、并发、断点续跑（`--deadline` / `--resume`）都是一等公民，跑一半也能接着来
- **回归可对比**——本地历史库加 `lowhunt diff`，两次扫描的差异一目了然；带过期时间的基线让 CI 只对新增问题报警
- **合规视角**——把发现映射到 WSTG / CWE / OWASP，并给出修复建议覆盖率
- **侵入性可控**——`passive / safe / intrusive / dangerous` 四级阶梯，生产环境与 AI agent 各有自己的天花板
- **密码学清单**——`lowhunt cbom` 从一次真实 TLS 握手导出 CycloneDX CBOM，标出过时算法与短密钥
- **AI 暴露面**——覆盖 Ollama、Open WebUI、Gradio、Streamlit、vLLM、LiteLLM、MCP 端点与常见向量库的未授权暴露
- **AI 可选**——本机 Ollama 提供摘要与裁决，也支持通过 MCP 把扫描器交给 AI agent；不装也不影响扫描
- **覆盖防腐**——仓库自带一条召回率门禁，每个检查族都必须全数命中，覆盖不会悄悄烂掉

Ascent-b3 is an async, plugin-driven web exposure scanner. It focuses on misconfigurations, information disclosure and missing security controls: hundreds of handwritten checks backed by a large curated catalogue keep watch over the common exposure surface, from response headers to TLS to JWT, and every finding attaches replayable request/response evidence. A single scan produces reports in JSON, SARIF, HTML and Markdown, optional local AI triage (via Ollama) is there when you want it, and an in-repo recall gate requires every check family to stay at full recall, so coverage cannot rot silently.

命令行入口为 `lowhunt`。

**第一次用？** 照 [docs/usage.md](docs/usage.md) 的使用指南走一遍，五分钟出第一份报告。

## 安装

需要 Python 3.10+。

```bash
pip install .
# 开发时可以用可编辑安装
pip install -e .
```

安装后可以直接用 `lowhunt` 命令。不安装也能在仓库根目录直接跑，但要先装运行时依赖（`pip install httpx rich PyYAML`，或直接 `pip install .`）：

```bash
python run.py --version
python run.py                 # 自带靶场 + 一次扫描
```

## 先跑一次看看

仓库自带一个只监听本机的演示靶场，另开一个终端：

```bash
python examples/vulnerable_site.py --port 8900      # 终端 A
python -m lowhunt scan -u http://127.0.0.1:8900 --profile quick -o reports/demo   # 终端 B
```

扫描完成后，控制台打印结果，JSON / SARIF / Markdown / HTML 四份报告写到 `reports/demo`。中文交互版一键脚本也可以直接用：`python 扫描.py`。

`--profile` 控制检查范围：

| 档位 | 范围 | 适合 |
|---|---|---|
| `quick` | 手写检查 | 第一次试跑、快速复查 |
| `standard` | 手写检查 + 带数据信号的模板 | 日常扫描 |
| `full`（默认） | 全部已注册检查 | 完整评估，耗时明显更长 |

第一次用建议先 `--profile quick`；`full` 会跑很久，别在没确认目标时一上来就用它。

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

`--fail-on` 决定退出码，`--min-confidence` / `--min-proof` 可以把报告收窄到"响应本身已证明"的那部分发现。

## 合规、基线与安全边界

```bash
lowhunt compliance reports/lowhunt-....json     # WSTG / CWE / OWASP 汇总
lowhunt scan -u https://site --compliance        # 扫描时顺带产出合规摘要
lowhunt baseline create reports/....json -o baseline.json --ttl-days 30
lowhunt scan -u https://site --baseline baseline.json
lowhunt baseline check reports/....json --baseline baseline.json --fail-on-new medium
lowhunt safety                                   # 侵入性四级阶梯与检查分布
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

## 输出

控制台 / JSON / SARIF / HTML / Markdown 等格式，可按需组合：

```bash
lowhunt scan -u https://site --profile quick --format sarif,json --min-severity low --fail-on medium
```

## 边界

- 只对你有授权的目标使用；`exploit` 类动作默认 dry-run，需要显式 `own_target` 才发送。
- 本地 AI 摘要 / 裁决需要本机 Ollama；不装也能用，只是没有摘要/裁决。默认模型 `qwen2.5:7b`（`triage` 默认 `llama3.1`），可用 `--model` 指定本机已装的其他模型。
- `history` / `db` 的本地库：源码运行时在仓库 `reports/lowhunt.db`，安装后在 `~/.lowhunt/reports/lowhunt.db`（可用环境变量 `LOWHUNT_HOME` 改位置）。
- `--render` 需要本机有可用的浏览器；没有时会退回普通抓取。
- `--transport go` 需要另行编译 Go 侧车二进制，源码包不含预编译文件。
- 这是一个面向批量交付的扫描器。

## 许可

MIT。见 `LICENSE`。
