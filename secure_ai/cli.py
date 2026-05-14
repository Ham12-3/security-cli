from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from secure_ai.ai.explainer import explain_report, fix_suggestions
from secure_ai.config import DEFAULT_JSON_REPORT, DEFAULT_MARKDOWN_REPORT, DEFAULT_REPORTS_DIR
from secure_ai.models import ScanReport
from secure_ai.reporters.json_reporter import write_json_report
from secure_ai.reporters.markdown_reporter import write_markdown_report
from secure_ai.scanners.dependencies import scan_dependencies
from secure_ai.scanners.git import scan_git_state
from secure_ai.scanners.secrets import scan_secrets
from secure_ai.scanners.semgrep import run_semgrep, scan_insecure_patterns

app = typer.Typer(help="Defensive AI security scanner for local projects.")
console = Console()


ReportFormat = Literal["json", "markdown"]


@app.command()
def scan(
    target: Annotated[Path, typer.Argument(help="Project path to scan.")],
    output_format: Annotated[ReportFormat, typer.Option("--format", "-f", help="Report format.")] = "json",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Report output path.")] = None,
    ai: Annotated[bool, typer.Option("--ai", help="Use AI for terminal explanation if an API key is configured.")] = False,
) -> None:
    """Run all available local scanners."""
    target = _validate_target(target)
    findings = []
    with console.status("[bold]Scanning for secrets...[/bold]"):
        findings.extend(scan_secrets(target))
    with console.status("[bold]Scanning dependencies...[/bold]"):
        findings.extend(scan_dependencies(target))
    with console.status("[bold]Scanning insecure code patterns...[/bold]"):
        findings.extend(scan_insecure_patterns(target))
    with console.status("[bold]Checking Git state...[/bold]"):
        findings.extend(scan_git_state(target))
    with console.status("[bold]Running Semgrep if installed...[/bold]"):
        semgrep_findings, semgrep_status = run_semgrep(target)
        findings.extend(semgrep_findings)

    report = ScanReport.build(target, findings, metadata={"semgrep": semgrep_status})
    output_path = _resolve_output(output, output_format)
    _write_report(report, output_path, output_format)
    _print_summary(report)
    console.print(f"[green]Report saved:[/green] {output_path}")
    if ai:
        console.print(explain_report(report, use_ai=True))


@app.command()
def secrets(
    target: Annotated[Path, typer.Argument(help="Project path to scan for secrets.")],
    output_format: Annotated[ReportFormat, typer.Option("--format", "-f", help="Report format.")] = "json",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Report output path.")] = None,
) -> None:
    """Scan only for exposed secrets."""
    target = _validate_target(target)
    report = ScanReport.build(target, scan_secrets(target), metadata={"scanner": "secrets"})
    output_path = _resolve_output(output, output_format)
    _write_report(report, output_path, output_format)
    _print_summary(report)
    console.print(f"[green]Report saved:[/green] {output_path}")


@app.command()
def deps(
    target: Annotated[Path, typer.Argument(help="Project path to scan for dependency risks.")],
    output_format: Annotated[ReportFormat, typer.Option("--format", "-f", help="Report format.")] = "json",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Report output path.")] = None,
) -> None:
    """Scan dependency manifests."""
    target = _validate_target(target)
    report = ScanReport.build(target, scan_dependencies(target), metadata={"scanner": "deps"})
    output_path = _resolve_output(output, output_format)
    _write_report(report, output_path, output_format)
    _print_summary(report)
    console.print(f"[green]Report saved:[/green] {output_path}")


@app.command("explain-risk")
def explain_risk(
    report_file: Annotated[Path, typer.Argument(help="Path to a generated JSON report.")],
    ai: Annotated[bool, typer.Option("--ai", help="Use AI only when explicitly requested and an API key is configured.")] = False,
) -> None:
    """Explain report findings in simple English."""
    report = _load_report(report_file)
    console.print(explain_report(report, use_ai=ai))


@app.command("fix-suggestions")
def fix_suggestions_command(
    report_file: Annotated[Path, typer.Argument(help="Path to a generated JSON report.")],
    ai: Annotated[bool, typer.Option("--ai", help="Use AI only when explicitly requested and an API key is configured.")] = False,
) -> None:
    """Show safe, non-mutating fix suggestions."""
    report = _load_report(report_file)
    console.print(fix_suggestions(report, use_ai=ai))


def _validate_target(target: Path) -> Path:
    if not target.exists():
        console.print(f"[red]Target does not exist:[/red] {target}")
        raise typer.Exit(2)
    return target.resolve()


def _resolve_output(output: Path | None, output_format: ReportFormat) -> Path:
    if output:
        return output
    filename = DEFAULT_MARKDOWN_REPORT if output_format == "markdown" else DEFAULT_JSON_REPORT
    return DEFAULT_REPORTS_DIR / filename


def _write_report(report: ScanReport, output: Path, output_format: ReportFormat) -> None:
    if output_format == "markdown" or output.suffix.lower() in {".md", ".markdown"}:
        write_markdown_report(report, output)
    else:
        write_json_report(report, output)


def _load_report(report_file: Path) -> ScanReport:
    try:
        data = json.loads(report_file.read_text(encoding="utf-8"))
        return ScanReport.model_validate(data)
    except FileNotFoundError:
        console.print(f"[red]Report file not found:[/red] {report_file}")
        raise typer.Exit(2)
    except (json.JSONDecodeError, ValidationError) as exc:
        console.print(f"[red]Could not read report:[/red] {exc}")
        raise typer.Exit(2)


def _print_summary(report: ScanReport) -> None:
    table = Table(title="Risk Summary")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    table.add_row("Critical", str(report.summary.critical), style="bold red")
    table.add_row("High", str(report.summary.high), style="red")
    table.add_row("Medium", str(report.summary.medium), style="yellow")
    table.add_row("Low", str(report.summary.low), style="cyan")
    table.add_row("Total", str(report.summary.total), style="bold")
    console.print(table)
