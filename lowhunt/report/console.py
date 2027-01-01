"""Terminal renderer.

Not a :class:`~lowhunt.report.base.Reporter` because it produces no document -
it writes to stdout as the scan finishes. Falls back to plain text if ``rich``
is missing, so a stripped-down install still reports.
"""

from __future__ import annotations

from lowhunt import i18n
from lowhunt.models import Finding, ScanResult, Severity

_SEV_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


class ConsoleReporter:
    """Prints to stdout. Kept outside the ABC on purpose: no file, no render()."""

    name = "console"
    extension = ""
    produces_file = False

    def __init__(self, *, show_evidence: bool = False, verbose: bool = False) -> None:
        self.show_evidence = show_evidence
        self.verbose = verbose

    def print_result(self, result: ScanResult) -> None:
        try:
            from rich.console import Console
        except ImportError:  # pragma: no cover - rich is a declared dependency
            self._plain(result)
            return

        console = Console()
        self._panel(console, result)
        if not result.findings:
            console.print("\n[green]No findings at or above the configured threshold.[/]\n")
            return
        grouped = _group(result)
        self._table(console, grouped)
        if self.verbose or self.show_evidence:
            self._details(console, grouped)
        console.print()

    # -- sections ---------------------------------------------------------- #

    @staticmethod
    def _panel(console, result: ScanResult) -> None:
        from rich.panel import Panel

        stats = result.stats
        effort = (
            f"{stats.requests} req · {stats.pages} page · "
            f"{stats.cached} cached · {stats.coalesced} coalesced · {stats.elapsed_s}s"
        )
        if stats.backpressure:
            effort += f" · throttled {stats.backpressure}x"
        console.print()
        console.print(Panel.fit(
            f"[bold]lowhunt[/] {result.version}\n"
            f"[dim]target[/]  {result.target.url}\n"
            f"[dim]window[/]  {result.started_at} → {result.finished_at}\n"
            f"[dim]effort[/]  {effort}\n"
            f"[dim]risk[/]    {result.risk_score}/100",
            border_style="cyan",
        ))

    @staticmethod
    def _table(console, grouped: dict[str, list[Finding]]) -> None:
        from rich.table import Table
        from rich.text import Text

        table = Table(show_header=True, header_style="bold", expand=True, box=None)
        table.add_column("Sev", width=7)
        table.add_column("ID", width=12)
        table.add_column("Title", ratio=3)
        table.add_column("Hits", width=5, justify="right")
        table.add_column("Conf", width=11)
        for check_id, items in grouped.items():
            top = items[0]
            table.add_row(
                Text(i18n.severity_label(top.severity.name),
                     style=_SEV_STYLE[top.severity]),
                check_id,
                i18n.check_title(str(check_id), str(top.title)),
                str(len(items)),
                i18n.confidence_label(top.confidence.name),
            )
        console.print()
        console.print(table)

    def _details(self, console, grouped: dict[str, list[Finding]]) -> None:
        from rich.panel import Panel

        for check_id, items in grouped.items():
            top = items[0]
            console.print(
                f"\n[bold]{check_id}[/] [dim]"
                f"{i18n.severity_label(top.severity.name)} · "
                f"{i18n.confidence_label(top.confidence.name)}[/]"
            )
            console.print(f"  {top.summary}")
            if top.remediation:
                console.print(f"  [green]fix:[/] {top.remediation}")
            for item in items[:10]:
                console.print(f"  [cyan]→[/] {item.url}")
            if len(items) > 10:
                console.print(f"  [dim]… {len(items) - 10} more[/]")
            if self.show_evidence and top.evidence:
                if top.evidence.request:
                    console.print(Panel(
                        top.evidence.request, title="request",
                        border_style="dim", expand=False,
                    ))
                if top.evidence.response:
                    console.print(Panel(
                        top.evidence.response, title="response",
                        border_style="dim", expand=False,
                    ))

    def _plain(self, result: ScanResult) -> None:  # pragma: no cover
        stats = result.stats
        print(f"\nlowhunt {result.version} — {result.target.url}")
        print(f"{stats.requests} requests, {stats.elapsed_s}s, "
              f"risk {result.risk_score}/100")
        if not result.findings:
            print("no findings")
            return
        for finding in result.sorted_findings():
            print(
                f"[{i18n.severity_label(finding.severity.name):<6}] {finding.check_id:<12} "
                f"{finding.url}  {finding.summary}"
            )


def _group(result: ScanResult) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {}
    for finding in result.sorted_findings():
        grouped.setdefault(finding.check_id, []).append(finding)
    return grouped


__all__ = ["ConsoleReporter"]
