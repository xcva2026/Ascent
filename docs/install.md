# 安装

需要 Python 3.10+ 和三个运行时依赖：`httpx`、`rich`、`PyYAML`（`pip install .` 会自动装）。

```bash
pip install .
```

装好后命令行入口是 `lowhunt`：

```bash
lowhunt --version
lowhunt list-checks
```

## 开发模式

```bash
pip install -e .
```

## 不安装直接跑

在仓库根目录，装好运行时依赖（`pip install httpx rich PyYAML`）后也可以：

```bash
python run.py --version
python run.py             # 自带靶场 + 一次扫描
```

## 离线机器

默认的隔离构建会去 PyPI 取构建后端。离线机器上如果本机已有 `wheel` 和 `setuptools>=64`，可以跳过隔离：

```bash
pip install --no-build-isolation -e .
```
