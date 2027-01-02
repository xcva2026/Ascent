# WSTG 覆盖矩阵

> ## 2027-01-02 复核（最新；下方 12-06 / 12-05 均为历史快照）
>
> ```
> 手写检查        222 条（182 + API/客户端/服务端深度 18 + AI 暴露 14 + 邮件深度 3
>                 + JWT/原型污染/window.open/证书密钥 5）
> 分族实验室      12 族 · 216 行（215 seeded + 1 demoted）
> 手写规则覆盖    167 in lab · 10 not applicable · 45 dynamic · 0 uncovered
> 召回门禁        12/12 家族 100%
> ```
>
> 本轮新增的检查大多带独立 planted fixture，进 `tools/lab/gate.py` 门禁；邮件深度与
> TLS 证书密钥无法由 HTTP 靶场证明，改为单元测试覆盖并在 `coverage.py` 标注原因。

> ## 2026-12-06 复核（本节为准，下方表格是 12-05 的快照，未逐行更新）
>
> 从代码直接数出来（`registry.discover()` + `lab.fixtures.all_defects()`）：
>
> ```
> 注册表        8,388 条（NUC 8,228 + 手写 160）
> 实验室        12 族 · 148 行（147 seeded + 1 demoted）
> 召回分母      147 + recall_lab 45 = 192
> 手写规则覆盖  156 / 160
> 未覆盖 4 条   LH-EML-001 · LH-TLS-002 · LH-TLS-003 · LH-TLS-004
> ```
>
> 变化：`LH-XXE-001` 已毕业并有门禁行（INPV 在 `--aggressive` 下 12/12），不再是缺口；
> `LH-CAC-007`、`LH-UPL-002`、`LH-SQL-002`、`LH-TOK-004` 都是本轮新增的已服务行。
> 剩下 4 条全部是**本机不可证明**：TLS-002 需要 80 端口 + 域名（规则对 IP 直接早退，已用真站他证确认规则有效），
> TLS-003/004 本机 OpenSSL 拒绝协商，EML-001 需要能返回大 TXT 的真 DNS。
>
> **TLS 族真站他证（2026-12-06）**：`www.webscantest.com` 的证书
> `notAfter = 2021-04-26T13:49:45Z`，签发者 Go Daddy G2，到期已 5 年 7 个月；
> 用 `cryptography` 直接解码服务器 DER 得到，不经扫描器。`LH-TLS-001` 在这类站上该报且能报。
> 同站 `http://` 与 `https://` 均返回 **403 Forbidden**（换 UA、加 Accept/Language 都一样），
> 因此它不能当深度爬取的目标——记在这里，省得下次再试。



> **gate 12/12 全绿。已服务 186 条**（recall_lab 45 + 分族实验室 141）。
> **手写规则覆盖 150 / 155** —— 只剩 5 条无法在本机证明（见末节）。

## 一、家族与条数

| 族 | 条数 | 说明 |
|---|---|---|
| tools/recall_lab.py | 45 | 原始带标签靶场，一次全跑 |
| SESS 会话 | 9 | Cookie 属性、CSRF、令牌走 GET |
| CONF 配置 | 26 | 24 条安全头 + 缓存 + 方法 + CORS + Host 回显 |
| ERRH 错误处理 | 3 | 堆栈 / 路径 / 源码泄漏 |
| INFO 信息收集 | 17 | 注释、sourcemap、server-status、security.txt、Actuator、profiler |
| CLNT 客户端 | 7 | 反射、JSONP、eval、DOM 跳转、SRI、URL 里的令牌、localStorage |
| INPV 注入 | 11 | SQL / LFI / SST 两条 / SRF 两条 / CRLF / 重定向三条 / 反序列化指纹 |
| ATHN 认证 | 5 | 登录回放、GET 表单、弱 JWT、OAuth state / redirect_uri |
| ATHZ 授权 | 2 | 双身份 IDOR，两个资源 |
| BUSL 业务逻辑 | 4 | 第三方表单、缓存欺骗、缓存矛盾、上传类型 |
| CRYP 传输加密 | 8 | 自签名 + 短命证书、HSTS、明文子资源与表单、明文 CORS 源 |
| APIT GraphQL | 4 | 内省、GET 查询、字段建议、__type |
| **EXP 目录族** | **45** | **从 exposure_catalog._HANDWRITTEN 生成**（见下） |
| **合计** | **186** | |

## 二、EXP 族：不写第二份清单

tools/lab/fixtures/exp.py 在 import 时读 lowhunt/exposure_catalog.py 的 45 行手写目录，
按「路径 → 该路径所有 row 的 marker 并集」生成路由：

- **目录改一行，实验室立刻跟着变**，不存在第二份会漂移的清单；
- 带 # 的两行（/#/overview、/#/）按 fragment 前的前缀归并到 / —— 浏览器不会把 fragment 发给服务器，
  照字面建路由等于永远不命中。

实测一次到位：**45/45**。

## 三、只剩 5 条无法在本机证明

| 规则 | 原因 |
|---|---|
| TLS-002（明文未跳转） | 需要 http + https 双监听器同一进程 |
| TLS-003 / TLS-004 | 本机 Python + OpenSSL 拒绝协商 TLS 1.0 与弱套件 |
| EML-001（SPF/DMARC） | 要真 DNS，离线靶场做不到 |
| HDR-024（TE + CL） | demoted：客户端栈会规范化 Transfer-Encoding，不经裸 socket 造不出来 |

## 四、这一轮又加的两条规矩

- **能生成的靶场就不要手写**：EXP 45 条一行没抄，全部从产品数据推导。
- **fragment 不是路径**：/#/x 的请求只会到 /，按字面建路由等于给自己造假漏。

## 五、下一步

1. gate.py 接进 CI（8,383 条规则里 150 条有证明，这个数字必须被门禁守住）。
2. 8,228 行 nuclei 目录项的**未授权确认**（authstate 已就绪，只接了 45 条手写项）。
3. TLS-002 的双监听器（可做，只是本轮没排上）。