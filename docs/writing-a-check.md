# 写一个新检查

来源：README「写一个新检查」。

## 待迁移内容

- 继承 `ObservationCheck` 或 `TargetCheck`，打 `@register`
- `meta` 字段含义（id / severity / cost / tags）
- `self.finding(slot=...)` 的唯一构造入口
- 门禁：断言级测试、中文标题、H/M 日文标题
