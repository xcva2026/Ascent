# 带标签靶场：怎么加一条缺陷

> 现在能跑的仍是 `tools/recall_lab.py`（45 条，一条命令出召回率）。
> 本目录是它长大后的形状：**数据与执行分开**，一族一个模块。

## 一条缺陷长什么样

```python
Defect(
    id="LAB-INPV-011",          # LAB-<族>-序号，族名与所在模块一致
    family="WSTG-INPV",
    path="/item?id=",           # 必须是站内绝对路径，期望的检查会打这里
    expects=("LH-SQL-001",),    # 必须是注册表里真实存在的 id
    summary="布尔盲注：状态码一致但正文偏移",
    milestone=PLANNED,          # planned = 只声明；seeded = 已在跑
)
```

## 六步

1. 选族：CONF / ATHN / ATHZ / SESS / INPV / ERRH / CRYP / BUSL / CLNT / INFO。
2. 写 `Defect`：**先写期望，再写实现**。期望写不出具体 check id 的，说明这条不该进靶场。
3. 让 handler 真的存在那个缺陷（不是"回显关键字"，是"能被利用"）。
4. 跑 `python tools/selfcheck.py` —— 靶场掉分先怀疑自己出的题。
5. 补一条反例：同族里"看起来像但正确"的响应，证明规则不乱报。
6. 把 `milestone` 从 `planned` 改成 `seeded`，并在 `docs/wstg/COVERAGE.md` 记一笔。

## 三条硬规矩（都是踩出来的）

- **先怀疑自己的输入**：SEC-001 用 AWS 文档占位键、DMP-001 用 text/html 送 SQL，最后都是题错。
- **别按现有规则反向出题**：按 WSTG 条目造，再去看哪条规则该命中；反过来造过三次，三次都错。
- **一条题只考一件事**：一条响应同时踩三条规则，掉分时你分不清是哪条没跑。
