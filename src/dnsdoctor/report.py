"""Render a DiagnosisReport to the terminal (rich) or as JSON."""

from __future__ import annotations

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import DiagnosisReport, Severity

# ASCII-only markers so output never crashes on legacy Windows consoles (cp1252).
_SEVERITY_STYLE = {
    Severity.OK: ("OK", "green"),
    Severity.INFO: ("i", "cyan"),
    Severity.WARN: ("!", "yellow"),
    Severity.FAIL: ("X", "bold red"),
}


def render(report: DiagnosisReport, as_json: bool = False, console: Console | None = None) -> None:
    if as_json:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
        return

    console = console or Console()

    # --- Header / overall verdict ---
    worst = report.worst_severity
    if report.healthy:
        header_style = "green"
        verdict = "Healthy — no problems detected"
    elif worst == Severity.WARN:
        header_style = "yellow"
        verdict = "Warnings — some issues need attention"
    else:
        header_style = "bold red"
        verdict = "Problems detected — action needed"

    console.print(
        Panel(
            Text(verdict, style=header_style),
            title=f"DnsDoctor - {report.domain}",
            subtitle="Route 53 zone found" if report.route53_zone_found else "No Route 53 zone (public checks only)",
        )
    )

    # --- Findings table (already ordered by the diagnosis engine) ---
    table = Table(show_lines=False, expand=True)
    table.add_column("", width=3, no_wrap=True)
    table.add_column("Source", style="dim", width=10, no_wrap=True)
    table.add_column("Finding", ratio=2)
    table.add_column("What to do", ratio=3, style="dim")

    for f in report.findings:
        icon, style = _SEVERITY_STYLE[f.severity]
        detail = f.detail
        finding_cell = Text(f.title, style=style)
        if detail:
            finding_cell.append(f"\n{detail}", style="dim")
        table.add_row(Text(icon, style=style), f.source, finding_cell, f.remediation or "-")

    console.print(table)

    # --- Records summary (when available) ---
    if report.records:
        rec_table = Table(title="Route 53 records", show_lines=False, title_style="dim")
        rec_table.add_column("Name")
        rec_table.add_column("Type", width=6)
        rec_table.add_column("TTL", width=6, justify="right")
        rec_table.add_column("Value")
        for rec in report.records:
            value = rec.alias_target and f"ALIAS -> {rec.alias_target}" or ", ".join(rec.values)
            rec_table.add_row(rec.name, rec.type, str(rec.ttl or "-"), value)
        console.print(rec_table)
