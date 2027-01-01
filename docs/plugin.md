# 第三方检查插件（D2）

状态：**未开始**。本页先定契约。

## 计划

- 通过 `entry_points: lowhunt.checks` 发现外部 check 模块
- 外部模块只依赖 `lowhunt.checks.contract`，不 import engine
- 示例包 30 行，CI 里装一次跑一遍
- 版本不匹配时给出明确错误，而不是静默跳过

## 可跑示例（D2）

`examples/plugin_demo.py` 是一条 30 行的检查，和内置检查用同一份契约：

```python
@register
class DemoGeneratorHeaderCheck(ObservationCheck):
    meta = CheckMeta(id="LH-PLG-001", ...)
    async def run(self, ctx, subject): ...
```

两种加载方式：

1. **装成发行版**：在 `pyproject.toml` 里声明入口点
   `[project.entry-points."lowhunt.checks"]`，装好后 `discover()` 自动导入；
2. **本地文件**：`LOWHUNT_PLUGINS=examples/plugin_demo.py python -m lowhunt list-checks`，
   多个用路径分隔符（Windows `;`，其它 `:`）隔开，也可以写模块名。

加载失败的插件只记一条 `failed to load plugin ...` 警告，扫描照常进行——
别人的插件有语法错误，不该让你的扫描起不来。
