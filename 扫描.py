"""一键扫站：运行后输入网址，回车即可；也可以直接把网址写在参数里。

    python 扫描.py                          # 双击 / 右键 Run，输入网址
    python 扫描.py example.com              # 不起交互，直接扫
    python 扫描.py --url https://x.test --no-open

扫描完成后会自动用浏览器打开最新报告。不需要记参数，不需要改配置。
"""

from __future__ import annotations

import sys
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

# Windows consoles default to GBK, which mangles the Chinese UI. Do this before
# anything is printed, not inside the CLI (which runs later).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
    except Exception:  # noqa: S110 - older/embedded interpreters lack it
        pass

LINE = "=" * 62


def _parse_argv(argv: list[str]) -> tuple[str, bool, int, int]:
    """Tiny argument reader: a URL, --no-open, --pages N, --depth N."""
    url = ""
    open_browser = True
    pages, depth = 60, 3
    index = 0
    while index < len(argv):
        item = argv[index]
        if item in ("--url", "-u") and index + 1 < len(argv):
            url = argv[index + 1]
            index += 2
            continue
        if item == "--no-open":
            open_browser = False
        elif item == "--pages" and index + 1 < len(argv):
            pages = int(argv[index + 1])
            index += 1
        elif item == "--depth" and index + 1 < len(argv):
            depth = int(argv[index + 1])
            index += 1
        elif not item.startswith("-") and not url:
            url = item
        index += 1
    return url, open_browser, max(1, pages), max(0, depth)


def _ask_url() -> str:
    print(LINE)
    print("  lowhunt 网站安全检查 —— 输入网址即可")
    print(LINE)
    print()
    print("  直接粘贴网址，回车开始。例如：")
    print("      example.com")
    print("      https://www.example.com")
    print()
    try:
        raw = input("  网址：").strip().strip('"').strip("'")
    except (EOFError, KeyboardInterrupt):
        return ""
    return raw


def _normalise(raw: str) -> str:
    if not raw:
        return ""
    if raw.lower().startswith(("http://", "https://")):
        return raw
    # Local fixtures speak plain HTTP; everything else gets HTTPS.
    host = raw.split("/")[0].split(":")[0]
    try:
        from lowhunt.utils import is_private_host

        scheme = "http" if is_private_host(host) else "https"
    except Exception:  # noqa: S110 - a sane default is enough here
        scheme = "https"
    return f"{scheme}://{raw}"


def _slug(url: str) -> str:
    from urllib.parse import urlsplit

    host = (urlsplit(url).hostname or "site").replace(":", "_")
    return host


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    url, open_browser, pages, depth = _parse_argv(args)
    if not url:
        url = _normalise(_ask_url())
    if not url:
        print("\n  没有输入网址，退出。")
        return 1
    out_dir = ROOT / "reports" / _slug(url)
    print()
    print(f"  正在检查：{url}")
    print("  第一次跑需要十几秒到一分钟，请稍候……")
    print()
    from lowhunt import i18n
    from lowhunt.cli import main as cli

    i18n.set_language("zh")
    code = cli([
        "scan",
        "-u", url,
        "-o", str(out_dir),
        "--lang", "zh",
        "--profile", "quick",
        "--format", "console,html,json",
        "--max-pages", str(pages),
        "--max-depth", str(depth),
    ])
    report = _newest_report(out_dir)
    print()
    print(LINE)
    if report:
        print(f"  报告已生成：{report}")
        if open_browser:
            try:
                webbrowser.open(report.as_uri())
                print("  已在浏览器中打开。")
            except Exception:  # noqa: S110 - a headless box has no browser
                print("  （浏览器没有自动打开，双击上面的路径即可）")
    else:
        print("  没有生成报告。请确认网址能正常访问后重试。")
    print(LINE)
    if code == 2:
        print("  检查过程中出错了，请看上面的错误信息。")
    return code


def _newest_report(directory: Path) -> Path | None:
    if not directory.is_dir():
        return None
    reports = sorted(directory.glob("*.html"), key=lambda p: p.stat().st_mtime, reverse=True)
    return reports[0] if reports else None


def _pause() -> None:
    """双击运行时，窗口不要一闪而过。"""
    try:
        if sys.stdin and sys.stdin.isatty():
            input("\n  按回车键退出……")
    except (EOFError, KeyboardInterrupt):
        pass


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    finally:
        _pause()
