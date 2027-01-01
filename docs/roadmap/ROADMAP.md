# lowhunt 升级路线图

> 本文件是**唯一的需求登记处**。每个条目的 ID 同时出现在对应文件的模块 docstring 里，
> 两边对不上时 `tests/test_scaffolding.py` 会失败。

状态说明：`scaffold` = 文件与契约已就位、**没有任何行为**；`未开始` = 连文件都还没建。

| ID | 条目 | 目标文件 | 依赖 | 阻塞 | 验收 | 状态 |
|---|---|---|---|---|---|---|
| A1 | 目录项接登录态对比 | lowhunt/authstate.py | auth, transport(anonymous) | exposures.py 接线 | 匿名与会话两响应比对，判定三档 | **已实现** |
| A2 | 多身份越权（IDOR） | lowhunt/identities.py + checks/idor.py | authstate, auth | LH-IDR-001 | A 的订单 B 能读 → HIGH | **已实现** |
| A3 | 反射上下文判定 | lowhunt/reflection.py | checks/xss.py | XSS-001 分级 | 落点分类 + CSP 交叉 | **已实现** |
| A4 | 时间盲注（默认关） | lowhunt/timing.py | inject | SQLi/LFI | 3 次采样中位数差 ≥2.5s | **已实现（模块级，检查未接线）** |
| A5 | XXE | lowhunt/xxe.py + checks/_pending/a5_xxe.py | ssrf(_Listener) | LH-XXE-001 | 回连监听器收到实体请求 | **已实现** |
| A6 | 缓存投毒（只读探测） | lowhunt/cachepoison.py + checks/_pending/a6_cache_poison.py | transport, inject | LH-CAC-007 | unkeyed 头改变响应且 Age>0 | **已实现（检查已接线：LH-CAC-007）** |
| A7 | 上传落地验证（--aggressive） | lowhunt/uploadprobe.py | files, transport | UPL-001 升级 | 随机名文件上传→取回→删除 | **已实现（模块级，检查未接线）** |
| A8 | JWT 深度 | lowhunt/jwtdepth.py + checks/_pending/a8_jwt_deep.py | tokens | LH-TOK-004 | 弱密钥字典验签命中，零请求 | **已实现（检查已接线：LH-TOK-004）** |
| A9 | 子域接管 | lowhunt/takeover.py + checks/_pending/a9_takeover.py | dnsq(CNAME) | LH-SUB-001 | CNAME 落到可认领指纹 | **已实现（模块级；CNAME 解析已补，阳性样本需真域名，LH-SUB-001 未注册）** |
| A10 | 认证后爬取 | lowhunt/engine.py | auth 登录 | A1/A2 前置 | 登录后 protected_paths 作为种子 | **已实现** |
| B1 | 签名检查器 | tools/check_signatures.py | protocols, contract | CI | 公共签名无 Any | **已实现** |
| B2 | 错误分类落地 | lowhunt/errors.py, lowhunt/transport.py | errors | B1 | TransportError 真正被抛出或被移除 | **已实现** |
| B3 | 断点续跑 | lowhunt/scanstate.py | registry, models | engine, cli | --resume 跳过已完成检查 | **已实现** |
| B4 | 时间预算 | lowhunt/deadline.py | engine | cli --deadline | 到点停新任务、统计 skipped_deadline、报告注明 | **已实现** |
| B5 | 全局预算/速率 | lowhunt/budget.py | ratelimit | engine.scan_many | 批量下总 rps 不超 --rate | **已实现** |
| B6 | 单循环调度 | lowhunt/webui/scheduler.py | webui.jobs | server.py | 重启后任务标记为中断 | **已实现（模块级，webui 未接线）** |
| B7 | findings 流式落盘 | lowhunt/findingsstore.py | models | engine, report | 大站内存不随 findings 线性增长 | **已实现（模块级，报告层未接线）** |
| B8 | 配置干跑 --check-config | lowhunt/cli/parser.py | config, auth | 扫描前 | 非法 auth 在扫描前报错 | **已实现** |
| B9 | 结构化日志 | lowhunt/logjson.py | utils.LOG | webui, cli | --log-json 一行一个对象 | **已实现** |
| C1 | 交付打包 zip | lowhunt/bundle.py | report | cli --bundle | 一包内含报告+证据+README | **已实现** |
| C2 | 复现命令 | lowhunt/repro.py | models.Evidence | markdown, html, webui | 每条 finding 附 curl | **已实现** |
| C3 | 检查库显示证据来源 | lowhunt/webui/static | severity_source/signal | — | 两列 + 过滤 | **已实现** |
| C4 | --format vscode | lowhunt/report/vscode.py | models | report/__init__ | IDE 能解析的问题行 | **已实现** |
| C5 | 语言数据外置 | locales/*.json | i18n.py | — | 704 条标题进 JSON，i18n 只读 | scaffold |
| C6 | 修复后自检提示 | lowhunt/notes.py | registry | report/* | 每条 finding 附重跑命令 | **已实现** |
| D1 | OpenAPI 生成 SDK | tools/gen_sdk.py | api/openapi.yaml | sdk/* | 生成物与手写层可 diff | **已实现** |
| D2 | 第三方检查插件 | docs/plugin.md + entry points | registry | — | 30 行示例插件可加载 | **已实现** |
| D3 | CI 模板三份 | ci/*.template | CLI | — | 三平台各一份，含 SARIF 上传 | **已实现** |
| D4 | 发布脚本 | tools/release.py | package, manifest, CHANGELOG | 每次发布 | 一条命令出全套产物 | **已实现** |
| D5 | 性能门禁 | tools/bench_gate.py | bench.py, hostile_site | CI | 请求数 ±5%、耗时 ±20% 越界即红 | **已实现** |
| D6 | 文档站 | docs/*.md + mkdocs.yml | README | — | mkdocs build 通过（联网时） | **已实现** |
| E1 | 每检查指标 | lowhunt/metrics.py | contract | json（`metrics`）, markdown | 最贵 10 条检查可见 | **已实现** |
| E2 | 扫描回放 HAR | lowhunt/har.py | snapshot | cli --har | Chrome DevTools 能打开 | **已实现** |
| E3 | 缓存/单飞命中率入报告 | lowhunt/report/* | transport.stats | — | console 与 json 都展示 | **已实现** |
| E4 | 速率曲线 | lowhunt/report/html.py | transport.stats | — | 报告内有迷你折线 | **已实现** |
| E5 | 目标级并发自适应 | lowhunt/autoscale.py | transport.backpressure | engine.scan_many | 429 比例升高时自动降并发 | **已实现（模块级，scan_many 未接线）** |

## 依赖关系（谁先谁后）

```
A10 认证后爬取 ─┬─> A1 目录项接登录态 ─> A2 多身份 IDOR
                └─> （没有它，A1/A2 拿不到后台页面）

B1 签名检查器 ─> B2 错误分类落地
B5 全局预算 ─┬─> E5 并发自适应
             └─> D5 性能门禁（要有稳定的负载基线）

B3 断点续跑 ─> B4 时间预算（两者共同决定 CI 可用性）
C1 交付包 ─> C2 复现命令 ─> C6 自检提示（同一条交付链）
D1 SDK 生成 ─> D4 发布脚本（发布要带 SDK 产物）
```

## 本轮的边界

- 只建文件与契约，**不加行为**：没有任何模块被 import，`discover()` 仍是 704 条，报告格式仍是 7 种。
- `lowhunt/checks/_pending/` 以 `_` 开头，`discover()` 会跳过整个包，所以 5 条待实现检查不会被注册。
- 三个工具脚本被调用时打印“未实现”并返回 2，不会假装成功。

## F. 曾经明确不做、现按用户要求纳入

> 决定与护栏见 [docs/adr/0001-out-of-scope-items-now-in-scope.md](../adr/0001-out-of-scope-items-now-in-scope.md)。
> 这五条以前写在「局限」里，现在写在路线图里——**不是偷偷改口，是把改口的理由和护栏一起落纸**。

| ID | 条目 | 目标文件 | 依赖 | 解决的问题 | 护栏 | 状态 |
|---|---|---|---|---|---|---|
| F1 | JS 渲染 / SPA 客户端路由 | lowhunt/browser/{chrome,spa}.py | transport, snapshot, crawl | 走 SPA 的站点 | Chrome 缺失时报错而非静默降级 | **已实现**（本机浏览器被沙箱挡住，未实跑） |
| F2 | 目录 / 子域爆破 | lowhunt/brute.py, lowhunt/subdomain.py, lowhunt/wordlists/ | files(基线), dnsq, transport | 覆盖率 | 只吃用户自己的字典；速率硬上限；CT 日志优先 | **已实现** |
| F3 | 攻击性利用 | lowhunt/exploit/{__init__,playbook,runner,audit}.py | models, logjson | 从「判定」到「证明可利用」 | dry-run 默认 + 必须声明 --own-target + 审计日志不可关 | **已实现** |
| F4 | 图形化桌面 App | desktop/{README.md,main.js,package.json} | lowhunt ui（控制台） | 没装 Python 的同事 | 不复制扫描逻辑；不绕过 token | **已实现**（Electron 未在本机运行） |
| F5 | 自动修复 | lowhunt/fix/{__init__,plan,verify}.py | models | 修完怎么确认 | 只产 diff，不改仓库；用原检查复跑验证 | **已实现** |

### F 系列的额外约束

- **F1 不能破坏「零依赖可跑」**：`lowhunt/browser` 只有在 `--render js` 时才被 import，浏览器缺失直接报错。
- **F2 不内置字典**：`--wordlist` 只接受用户文件，仓库里只有 `wordlists/README.md`。
- **F3 的三道闸**：dry-run 默认、`--own-target` 必须先声明、审计日志 fsync 后动作才执行。
- **F4 只有一个会失败的入口**：`node desktop/main.js` 退出码 2，避免「看起来有窗口」。
- **F5 不写仓库**：产出 unified diff + 用原检查复跑验证，绝不 in-place 编辑。

