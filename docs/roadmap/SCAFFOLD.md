# 本轮新增文件（scaffold，无行为）

共 50 个文件。全部不含业务逻辑：唯一的可执行代码是 `raise NotImplementedError`。

| 文件 | 用途 |
|---|---|
| `lowhunt/authstate.py` | A1 登录态对比：给定 URL 比对「有会话 / 匿名」两份响应 |
| `lowhunt/identities.py` | A2 多身份探测：同一请求分别以 A / B / 匿名发出 |
| `lowhunt/reflection.py` | A3 反射落点分类：script 体 / 属性 / 文本 / URL |
| `lowhunt/timing.py` | A4 时间侧信道采样与显著性判定 |
| `lowhunt/xxe.py` | A5 外部实体探测（复用 SSRF 的环回监听器） |
| `lowhunt/cachepoison.py` | A6 unkeyed 头探测（只读，不写缓存） |
| `lowhunt/uploadprobe.py` | A7 上传落地验证（--aggressive，随机名，取回即删） |
| `lowhunt/jwtdepth.py` | A8 JWT 弱密钥 / kid 注入（零请求） |
| `lowhunt/takeover.py` | A9 CNAME 链与接管指纹比对 |
| `lowhunt/scanstate.py` | B3 每目标进度持久化（--resume 的前置） |
| `lowhunt/deadline.py` | B4 墙钟预算：还能不能开新任务 |
| `lowhunt/budget.py` | B5 批量扫描共享令牌桶与请求预算 |
| `lowhunt/findingsstore.py` | B7 findings 流式落盘，内存只留摘要 |
| `lowhunt/logjson.py` | B9 一行一个 JSON 的结构化日志 |
| `lowhunt/bundle.py` | C1 报告 + 证据打成一个 zip |
| `lowhunt/repro.py` | C2 每条 finding 的 curl 复现命令 |
| `lowhunt/notes.py` | C6 修完后的自检命令 |
| `lowhunt/har.py` | E2 扫描请求序列写成 HAR 1.2 |
| `lowhunt/metrics.py` | E1 每检查的请求数 / 耗时 / 命中数 |
| `lowhunt/autoscale.py` | E5 按 429 比例建议目标级并发 |
| `lowhunt/report/vscode.py` | C4 编辑器问题匹配器格式（未注册） |
| `lowhunt/webui/scheduler.py` | B6 单事件循环 + 队列调度（替换线程与任务） |
| `lowhunt/checks/_pending/__init__.py` | 待实现检查包：下划线前缀，discover() 跳过 |
| `lowhunt/checks/_pending/a2_idor.py` | LH-IDR-001 占位（未注册） |
| `lowhunt/checks/_pending/a5_xxe.py` | LH-XXE-001 占位（未注册） |
| `lowhunt/checks/_pending/a6_cache_poison.py` | LH-CAC-007 占位（未注册） |
| `lowhunt/checks/_pending/a8_jwt_deep.py` | LH-TOK-004 占位（未注册） |
| `lowhunt/checks/_pending/a9_takeover.py` | LH-SUB-001 占位（未注册） |
| `tools/release.py` | D4 发布：版本 → 变更日志 → 测试 → 打包 → 哈希 |
| `tools/gen_sdk.py` | D1 由 openapi.yaml 生成四语言 SDK 骨架 |
| `tools/check_signatures.py` | B1 公共签名不得出现 Any（无 mypy 时的替代） |
| `tools/bench_gate.py` | D5 性能门禁：请求数 / 耗时越界即失败 |
| `ci/gitlab-ci.job.yml.template` | D3 GitLab CI 模板 |
| `ci/Jenkinsfile.template` | D3 Jenkins 模板 |
| `ci/azure-pipelines.yml.template` | D3 Azure Pipelines 模板 |
| `locales/en.json` | C5 英文标题外置占位 |
| `locales/zh.json` | C5 中文标题外置占位 |
| `locales/ja.json` | C5 日文标题外置占位 |
| `locales/README.md` | C5 迁移说明（现仍以 i18n.py 为真源） |
| `docs/roadmap/ROADMAP.md` | 唯一需求登记处：36 条、依赖图、验收标准、状态 |
| `docs/roadmap/SCAFFOLD.md` | 本文件：本轮新增清单与「为什么不影响现有功能」 |
| `docs/index.md` | D6 文档首页 |
| `docs/install.md` | D6 安装页（待迁移） |
| `docs/usage.md` | D6 用法页（待迁移） |
| `docs/architecture.md` | D6 架构页（待迁移） |
| `docs/writing-a-check.md` | D6 写检查页（待迁移） |
| `docs/plugin.md` | D2 插件契约（未开始） |
| `docs/faq.md` | D6 FAQ |
| `mkdocs.yml` | D6 mkdocs 骨架 |
| `tests/test_scaffolding.py` | 把「脚手架必须保持惰性」写成 26 条断言 |

## 为什么不会影响现有功能

- **没有任何模块被 import**：新文件只被 `tests/test_scaffolding.py` 显式导入，产品代码里没有 `import lowhunt.authstate` 之类。
- **`lowhunt/checks/_pending/` 以 `_` 开头**：`registry.discover()` 跳过整个包，5 条待实现检查不会被注册（`discover()` 仍是 704）。
- **`report/vscode.py` 没进 `_REGISTRY`**：报告格式仍是 7 种。
- **工具脚本返回 2 而不是 0**：被调用时打印「未实现」并 `return 2`，不伪装成功。
- 以上四条都写进 `tests/test_scaffolding.py`，谁破坏谁红。

## 相互依赖（摘要）

```
A10 认证后爬取 ─┬─> A1 登录态对比 ─> A2 多身份 IDOR
B5 全局预算 ────┴─> E5 并发自适应 ─> D5 性能门禁
B3 断点续跑 ─────> B4 时间预算
C1 交付包 ───────> C2 复现命令 ─> C6 自检提示
D1 SDK 生成 ─────> D4 发布脚本
```


## F 系列追加（本轮二次提交）

用户明确要求把原「明确不做」的五项也纳入，于是追加以下文件。同样只有契约、没有行为。

| 文件 | 用途 |
|---|---|
| `lowhunt/browser/__init__.py` | F1 可选渲染包的入口（空导出，按开关 import） |
| `lowhunt/browser/cdp.py` | F1 Chrome DevTools Protocol 客户端 |
| `lowhunt/browser/spa.py` | F1 渲染后 DOM 与 history 的客户端路由发现 |
| `lowhunt/brute.py` | F2 目录/文件爆破（用户自带字典 + 404 基线 + 速率硬上限） |
| `lowhunt/subdomain.py` | F2 子域枚举（CT 日志优先，DNS 解析） |
| `lowhunt/wordlists/README.md` | F2 字典约定：不 vendor，只吃用户文件 |
| `lowhunt/exploit/__init__.py` | F3 三道闸的说明（dry-run / own-target / 审计） |
| `lowhunt/exploit/playbook.py` | F3 声明式剧本模型与步骤白名单 |
| `lowhunt/exploit/runner.py` | F3 剧本执行器（默认 dry-run） |
| `lowhunt/exploit/audit.py` | F3 动作审计（动作前 fsync） |
| `lowhunt/fix/__init__.py` | F5 只产 patch、不改仓库的说明 |
| `lowhunt/fix/plan.py` | F5 FixPlan 模型（unified diff + 关掉哪条检查） |
| `lowhunt/fix/verify.py` | F5 用原检查复跑验证修复 |
| `desktop/README.md` | F4 桌面壳定位与三条硬约束 |
| `desktop/main.js` | F4 唯一入口，直接抛未实现（退出码 2） |
| `desktop/package.json` | F4 壳的元数据（无依赖、无构建） |
| `docs/adr/0001-out-of-scope-items-now-in-scope.md` | 为什么推翻五个「不做」、各自护栏、撤销条件 |

新增的护栏断言（`tests/test_scaffolding.py`）：

- `import lowhunt` 之后 `lowhunt.browser` / `lowhunt.exploit` / `lowhunt.fix` / `lowhunt.brute` / `lowhunt.subdomain` **不得出现在 `sys.modules`**；
- `desktop/main.js` 必须包含 `scaffolded` 字样（入口必须诚实地失败）；
- ROADMAP 必须覆盖 A1–E5 与 F1–F5 全部 id。

