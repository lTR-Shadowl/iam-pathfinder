"""Command-line interface for IAM Pathfinder."""

from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from .analyzer import analyze_iam, load_rules
from .graph import IAMGraph
from .parsers import load_snapshot
from .reporter import export_html_report, export_json_report, render_terminal_report


@click.group()
@click.version_option(package_name="iam-pathfinder")
def main() -> None:
    """IAM Pathfinder — Offline Cloud IAM Permission Graph & Least-Privilege Auditor."""


@main.command()
@click.argument("snapshot_file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--provider",
    type=click.Choice(["aws", "gcp"], case_sensitive=False),
    default=None,
    help="Cloud provider (auto-detected if omitted).",
)
@click.option(
    "--rules",
    "rules_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to custom YAML rules file.",
)
@click.option("--json", "json_out", type=click.Path(dir_okay=False), default=None, help="Save JSON report.")
@click.option("--html", "html_out", type=click.Path(dir_okay=False), default=None, help="Save HTML report.")
def scan(
    snapshot_file: str,
    provider: str | None,
    rules_path: str | None,
    json_out: str | None,
    html_out: str | None,
) -> None:
    """Audit an exported AWS or GCP IAM JSON snapshot for privilege escalation paths."""
    console = Console()
    resolved_provider, principals, policies = load_snapshot(snapshot_file, provider=provider)
    graph = IAMGraph.build(principals, policies)
    report = analyze_iam(
        provider=resolved_provider,
        source_file=snapshot_file,
        principals=principals,
        policies=policies,
        graph=graph,
        rules_path=rules_path,
    )
    render_terminal_report(report, console=console)

    if json_out:
        out = export_json_report(report, json_out)
        console.print(f"[green]JSON report saved to:[/green] {out}")
    if html_out:
        out = export_html_report(report, html_out)
        console.print(f"[green]HTML report saved to:[/green] {out}")


@main.command()
@click.argument("snapshot_file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--provider",
    type=click.Choice(["aws", "gcp"], case_sensitive=False),
    default=None,
    help="Cloud provider (auto-detected if omitted).",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["mermaid", "dot"], case_sensitive=False),
    default="mermaid",
    show_default=True,
    help="Graph export format.",
)
@click.option("--out", type=click.Path(dir_okay=False), default=None, help="Write graph to file.")
def graph(snapshot_file: str, provider: str | None, fmt: str, out: str | None) -> None:
    """Export the IAM permission & trust graph in Mermaid or Graphviz DOT format."""
    _, principals, policies = load_snapshot(snapshot_file, provider=provider)
    iam_graph = IAMGraph.build(principals, policies)
    content = iam_graph.to_mermaid() if fmt.lower() == "mermaid" else iam_graph.to_dot()

    if out:
        Path(out).write_text(content, encoding="utf-8")
        click.echo(f"Graph exported to {out}")
    else:
        click.echo(content)


@main.command()
@click.option(
    "--rules",
    "rules_path",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to custom YAML rules file.",
)
def rules(rules_path: str | None) -> None:
    """List all loaded IAM audit rules."""
    console = Console()
    loaded = load_rules(rules_path)
    table = Table(title="Loaded IAM Pathfinder Rules", show_header=True, header_style="bold cyan")
    table.add_column("ID", width=12)
    table.add_column("Provider", width=10)
    table.add_column("Severity", width=10)
    table.add_column("Title")

    for r in loaded:
        table.add_row(r["id"], r["provider"].upper(), r["severity"], r["title"])
    console.print(table)


if __name__ == "__main__":
    main()
