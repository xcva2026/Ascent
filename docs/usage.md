# 使用指南

第一次拿到这个工具？照这篇走，五分钟出第一份报告。

所有示例命令都已随仓库验证过；看不懂的概念先用默认值，别改。

## 0. 准备

- Python **3.10+**（Windows 安装时勾选 *Add python.exe to PATH*）。
- 安装（二选一）：

  ```bash
  pip install git+https://github.com/xcva2026/Ascent   # 远程装
  # 或
  git clone https://github.com/xcva2026/Ascent && cd Ascent && pip install -e .
  ```

- 验证安装：

  ```bash
  lowhunt --version
  ```

  报缺依赖时补一句 `pip install httpx rich PyYAML` 即可。

## 1. 第一次跑：先打自带的演示靶场

仓库自带一个只监听本机的漏洞演示站，**不碰任何真实目标**。开两个终端：

```bash
# 终端 A（在仓库根目录）
python examples/vulnerable_site.py --port 8900

# 终端 B
python -m lowhunt scan -u http://127.0.0.1:8900 --profile quick -o reports/demo
```

十几秒后终端 B 打印结果，`reports/demo/` 里落好 JSON / SARIF / Markdown / HTML 四份报告。

中文交互版一键脚本（起靶场 → 扫描 → 出报告，全程问答式）也可以直接用：

```bash
python 扫描.py
```

## 2. 怎么看报告

- **控制台输出**：扫描结束直接读，每条结论带复现用的请求/响应证据。
- **JSON / SARIF / Markdown**：纯文件，编辑器或 CI 里直接用。
- **HTML / 交互界面**：双击 `index.html` 白屏是浏览器安全限制，不是坏了；改用本地界面看：

  ```bash
  python -m lowhunt ui        # 仓库内；安装后可直接 lowhunt ui
  ```

## 3. 扫真实目标（必须是你有授权的）

```bash
lowhunt scan -u https://target --profile quick -o reports/site
```

常用的收紧手段：

```bash
--format sarif,json --min-severity low --fail-on medium   # CI 友好：中危以上退出非零
-f targets.txt --concurrency 8 --rate 20                  # 批量目标 + 限速
--max-pages 14 --max-depth 3                              # 限制抓取范围
--tags cors,headers                                       # 只跑某类检查
--check LH-FIL-001                                        # 只跑某一个检查
--lang zh                                                 # 报告标题/标签用中文
--deadline 30m                                            # 定时停，配合 --resume 续跑
```

每条结论都自带证据；要把证据单独打包给别人看：

```bash
lowhunt pack -r reports/site/report.json -o evidence/
```

## 4. 档位怎么选

| 档位 | 范围 | 适合 |
|---|---|---|
| `quick` | 手写检查 | 第一次试跑、快速复查 |
| `standard` | 手写检查 + 带数据信号的模板 | 日常扫描 |
| `full`（默认） | 全部已注册检查 | 完整评估，**耗时明显更长** |

原则：先 `quick` 看地形，再决定要不要上 `full`。`full` 挂一晚上是正常的，配 `--deadline` 更稳。

## 5. 报告之后

```bash
lowhunt explain LH-COR-001                                  # 某个检查是什么、怎么判
lowhunt diff reports/old.json reports/new.json --fail-on-new medium   # 两次扫描对比
lowhunt report reports/scan.json --format html,markdown,sarif,pdf -o reports/out  # 离线重渲染（PDF 需本机 Chrome/Edge）
lowhunt report reports/scan.json --min-confidence confirmed  # 只看响应本身已证明的发现
lowhunt list-checks                                          # 全部检查清单
lowhunt formats                                              # 全部输出格式
lowhunt cve --tech tomcat/7.0                                # 已知 CVE 对号
lowhunt footprint -r report.json                             # 目标技术栈画像
lowhunt history                                              # 历史扫描（本地库）
```

Markdown / HTML 报告开头有一个 **Fix first** 排序块：按严重度 × 置信度 × 证明级别 × 「是否属于常被利用的弱点类」给出前几条该先修的发现，每条都带一句理由，排序算式是公开的、可手算复核。JSON 报告的 `fix_first` 字段是同一份排序。

更多外围能力（子域、端口、服务识别、截图、APK、证据复核、AI 摘要）见 README「更多命令」一节。

## 6. 本地 AI（可选，不装不影响扫描）

摘要/裁决走本机 [Ollama](https://ollama.com)：

```bash
lowhunt triage -r report.json          # AI 复核报告，默认模型 llama3.1
lowhunt ask -r report.json -q "which finding should I fix first?"
```

默认模型 `qwen2.5:7b`，可用 `--model` 换成本机已装的其他模型。没有 Ollama 时工具一切功能可用，只是没有 AI 摘要/裁决。

此外 `lowhunt mcp` 把扫描器作为 MCP 工具交给 Claude Code 这类 AI agent：agent 能列检查、解释检查、跑扫描、翻看结果与证据。四条硬栏杆（`--allow-target` 默认只许扫本机回环；`--max-profile` 默认封顶 `standard`；`--max-safety-level` 默认 `safe`；`--max-pages-cap` 限制页数）在启动时定死，agent 改不了。需要先装可选依赖：`pip install 'ascent-b3[mcp]'`。

需要登录态时加 `--accounts accounts.yaml`：agent 只传账号名，口令从服务端环境变量读取，账号绑定允许的主机，任何工具都不会返回口令。工具列表：`list_checks`、`explain_check`、`scan_target`、`list_scans`、`get_results`、`get_finding`、`list_accounts`。

## 6.1 合规、基线与侵入性边界

```bash
lowhunt compliance reports/lowhunt-....json     # 按 WSTG / CWE / OWASP 汇总
lowhunt scan -u https://site --compliance        # 扫描时顺带写合规摘要
lowhunt baseline create reports/....json -o baseline.json --ttl-days 30
lowhunt scan -u https://site --baseline baseline.json
lowhunt baseline check reports/....json --baseline baseline.json --fail-on-new medium
lowhunt safety                                   # 看四级阶梯与各类检查数量
lowhunt scan -u https://site --safety-level passive
lowhunt cbom https://site                        # 导出 CycloneDX CBOM
```

基线规则默认 30 天过期，过期后不会再抑制对应发现，并提示复核。对生产目标建议 `--safety-level passive` 或 `safe`，把会写状态、发攻击载荷的检查挡在门外。

CI 里还可以按置信度与证明级别收窄报告：

```bash
lowhunt scan -u https://site --min-confidence confirmed --min-proof differential
```

`--min-confidence`（`tentative` / `firm` / `confirmed`）过滤启发式发现，`--min-proof`（`fingerprint` / `differential` / `confirmed`）过滤证明强度。两个开关默认都不过滤；JSON 报告的 `verdicts` 字段会给出各档数量与最弱证明级别。

## 7. 配置文件

```bash
lowhunt init-config > lowhunt.yaml
```

同目录下的 `lowhunt.yaml` 扫描时自动读取，不写配置也能跑。可改并发、限速、抓取范围、检查过滤、输出格式等。

> **Windows PowerShell 坑**：`>` 重定向默认写出 UTF-16，会报编码错误。请用
> `lowhunt init-config | Out-File -Encoding utf8 lowhunt.yaml`，确保文件是 UTF-8。

## 8. 常见问题

| 现象 | 处理 |
|---|---|
| 控制台/HTML 打开白屏 | 别双击文件，跑 `python -m lowhunt ui` 起本地界面 |
| 扫描很久没结果 | 用 `--profile quick`；全量检查很多，慢站会更久 |
| 报告里没有中文 | 加 `--lang zh`（默认英文） |
| `lowhunt` 命令不存在 | 没装成功：`pip install .` 后重开终端 |
| 缺依赖报错 | `pip install httpx rich PyYAML` |
| 配置文件编码报错 | 见第 7 节 PowerShell 坑 |

## 9. 注意事项

- **只对你有授权的目标使用**；`exploit` 类动作默认 dry-run，需要显式 `own_target` 才发送。
- 这是面向批量交付的暴露面扫描器：不做 RCE 利用，不覆盖业务逻辑与深度越权；扫描结果是线索和证据，不是判决书。
- **生产目标先降档**：建议 `--safety-level passive` 或 `safe`，配合 `--concurrency` / `--rate` / `--max-pages` / `--deadline` 控制强度；`--safety-level` 四级为 `passive / safe / intrusive / dangerous`，默认保留 `dangerous` 以兼容旧行为。
- **报告和证据包含敏感数据**：请求/响应里可能出现 Cookie、令牌、内网地址和业务内容，转发前自行脱敏并确认范围。
- **基线不是永久豁免**：默认 30 天过期，过期后恢复告警并提示复核；过期规则可用 `lowhunt baseline list` 查看。
- **AI 相关功能均为可选**：需要本机 Ollama；生成长度有上限（`num_predict`），小模型仍可能慢或答偏，用 `--model` 选合适模型，结论请人工复核。
- **浏览器相关功能需要本机 Chrome/Edge**：`--render`、`report --format pdf`、`shot`；没有浏览器时 `--render` 退回普通抓取，PDF 明确报错，`shot` 报缺浏览器。
- **配置编码**：Windows PowerShell 的 `>` 会写出 UTF-16，按第 7 节用 `Out-File -Encoding utf8`。
- **本地数据位置**：`history` / `db` 的库在源码目录 `reports/lowhunt.db`，安装后在 `~/.lowhunt/reports/lowhunt.db`，可用 `LOWHUNT_HOME` 修改；控制台默认只监听本机，用 `--port` 改端口，暴露到非回环地址时请使用令牌保护。
- **`--transport go` 的 Go 侧车需要自行编译**，源码包不含预编译文件。
- **发布包校验**：从 Release 下载的 zip 请先用同一页面的 `SHA256SUMS` 校验。
- **版本号说明**：发布名 `1.0.0-b3-Pro` 对应 Python 包元数据 `1.0.0b3+pro`，是同一版本的不同记法。
- 许可：MIT，见 `LICENSE`。
