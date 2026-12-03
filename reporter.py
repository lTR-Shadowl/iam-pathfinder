"""Terminal, JSON, Markdown, and HTML reporting for IAM Pathfinder."""

import json
from pathlib import Path

from jinja2 import Template
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .models import ScanReport

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>IAM Pathfinder Audit Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }
    .container { max-width: 1100px; margin: 0 auto; }
    h1 { color: #38bdf8; margin-bottom: 0.25rem; }
    .meta { color: #94a3b8; margin-bottom: 1.5rem; font-size: 0.95rem; }
    .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-bottom: 2rem; }
    .card { background: #1e293b; border-radius: 10px; padding: 1rem; border: 1px solid #334155; }
    .card .num { font-size: 1.8rem; font-weight: 700; }
    .CRITICAL { color: #f87171; }
    .HIGH { color: #fb923c; }
    .MEDIUM { color: #facc15; }
    .LOW { color: #38bdf8; }
    .finding { background: #1e293b; border-left: 4px solid #38bdf8; border-radius: 8px; padding: 1.25rem; margin-bottom: 1rem; }
    .finding.CRITICAL { border-left-color: #ef4444; }
    .finding.HIGH { border-left-color: #f97316; }
    .finding.MEDIUM { border-left-color: #eab308; }
    .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; background: #0f172a; }
    code { background: #0f172a; padding: 0.15rem 0.4rem; border-radius: 4px; color: #7dd3fc; font-size: 0.85rem; }
    .remediation { margin-top: 0.75rem; padding: 0.75rem; background: #0f172a; border-radius: 6px; color: #86efac; }
  </style>
</head>
<body>
  <div class="container">
    <h1>IAM Pathfinder Audit Report</h1>
    <div class="meta">
      Provider: <strong>{{ report.provider | upper }}</strong> |
      Source: <code>{{ report.source_file }}</code> |
      Principals: <strong>{{ report.total_principals }}</strong> |
      Graph Edges: <strong>{{ report.total_edges }}</strong>
    </div>
    <div class="cards">
      <div class="card"><div>Critical</div><div class="num CRITICAL">{{ counts.CRITICAL }}</div></div>
      <div class="card"><div>High</div><div class="num HIGH">{{ counts.HIGH }}</div></div>
      <div class="card"><div>Medium</div><div class="num MEDIUM">{{ counts.MEDIUM }}</div></div>
      <div class="card"><div>Low</div><div class="num LOW">{{ counts.LOW }}</div></div>
    </div>
    {% for f in report.findings %}
    <div class="finding {{ f.severity }}">
      <div>
        <span class="badge {{ f.severity }}">{{ f.severity }}</span>
        <strong>{{ f.rule_id }} — {{ f.title }}</strong>
      </div>
      <p><strong>Principal:</strong> <code>{{ f.principal }}</code></p>
      <p><strong>Path:</strong> <code>{{ f.path | join(" -> ") }}</code></p>
      <p>{{ f.description }}</p>
      <div class="remediation"><strong>Remediation:</strong> {{ f.remediation }}</div>
    </div>
    {% endfor %}
  </div>
</body>
</html>
"""


def render_terminal_report(report: ScanReport, console: Console | None = None) -> None:
    console = console or Console()
    counts = report.severity_counts()

    summary = (
        f"[bold]Provider:[/bold] {report.provider.upper()}   "
        f"[bold]Principals:[/bold] {report.total_principals}   "
        f"[bold]Graph Edges:[/bold] {report.total_edges}\n"
        f"[bold red]CRITICAL:[/bold red] {counts['CRITICAL']}  "
        f"[red]HIGH:[/red] {counts['HIGH']}  "
        f"[yellow]MEDIUM:[/yellow] {counts['MEDIUM']}  "
        f"[cyan]LOW:[/cyan] {counts['LOW']}"
    )
    console.print(Panel(summary, title="IAM Pathfinder Audit Summary", border_style="blue"))

    if not report.findings:
        console.print("[bold green]No risky IAM paths detected.[/bold green]")
        return

    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("Rule", style="dim", width=12)
    table.add_column("Severity", width=10)
    table.add_column("Principal", width=28)
    table.add_column("Finding & Path")
    table.add_column("Remediation")

    for f in report.findings:
        sev_style = SEVERITY_COLORS.get(f.severity.upper(), "white")
        path_str = " -> ".join(p.split("/")[-1] for p in f.path)
        table.add_row(
            f.rule_id,
            f"[{sev_style}]{f.severity}[/{sev_style}]",
            f.principal.split("/")[-1],
            f"[bold]{f.title}[/bold]\n[dim]{path_str}[/dim]",
            f.remediation,
        )

    console.print(table)


def export_json_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def export_html_report(report: ScanReport, output_path: str | Path) -> Path:
    path = Path(output_path)
    template = Template(HTML_TEMPLATE)
    html = template.render(report=report, counts=report.severity_counts())
    path.write_text(html, encoding="utf-8")
    return path
