# lowhunt 桌面壳（F4）

状态：**可用**（2026-11-29 实测：启动后控制台 `/api/v1/meta` 返回 200，窗口加载同一控制台）。

## 启动

```powershell
cd desktop
set ELECTRON_RUN_AS_NODE=      # 关键：DSH/PyCharm 之类宿主会把它设成 1，此时 Electron 退化成 node
npx electron . --no-sandbox --disable-gpu
```

- `ELECTRON_RUN_AS_NODE=1` 时 `require("electron")` 返回的是 npm 包的路径字符串，`app` 是 undefined；
  现在会打印明确错误并退出，不再抛 `Cannot read properties of undefined (reading 'whenReady')`。
- 在受限沙箱（例如 DSH 的 workspace-write）里创建窗口会因 mojo IPC 被拒而 **FATAL: 拒绝访问 (0x5)**，
  需要交互式会话或完全访问权限。

## 定位

桌面包**不重复实现界面**：它启动 `python run.py ui`，把已有的控制台（五页、token、事件流）装进一个原生窗口。
这样维护面只有一个：Web 控制台。

## 两条候选路线

| 路线 | 代价 | 何时选 |
|---|---|---|
| Electron | 150 MB 起，需 Node 与打包脚本 | 想要最小改动、复用现有 Web UI |
| Tauri | 10 MB 级，需 Rust 工具链 | 想要小体积、可签名的安装包 |

## 无论哪条，三条硬约束

1. 不复制扫描逻辑：桌面壳只调 CLI 与控制台 API；
2. 不偷偷提权：非回环绑定仍要 token，桌面壳不能绕过；
3. 打包产物必须能`没有 Python 也能看报告`——报告是静态 HTML，壳只负责打开它。

## 现在的状态

`node desktop/main.js` 会直接报未实现并退出码 2。