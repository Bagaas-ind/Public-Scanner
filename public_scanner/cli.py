"""Command-line interface."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from public_scanner.models import Finding, ScanResult
from public_scanner.reporting import write_reports
from public_scanner.scanners.dns_scan import inspect_dns
from public_scanner.scanners.http_scan import inspect_http
from public_scanner.scanners.passive import discover_subdomains
from public_scanner.scanners.tls_scan import inspect_tls
from public_scanner.scope import add_scope, is_in_scope
from public_scanner.utils import normalize_domain

app = typer.Typer(no_args_is_help=True, help="Public information reconnaissance and asset inspection.")
scope_app = typer.Typer(help="Manage locally authorized targets for active inspection.")
app.add_typer(scope_app, name="scope")
console = Console()


@app.callback()
def main() -> None:
    """PUBLIC SCANNER — Public Information & OSINT Toolkit."""


@scope_app.command("add")
def scope_add(
    domain: Annotated[str, typer.Argument(help="Domain you own or are authorized to assess.")],
    reason: Annotated[str, typer.Option(prompt=True, help="Why is this target authorized?")],
) -> None:
    try:
        add_scope(domain, reason)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"[green]Added [bold]{normalize_domain(domain)}[/bold] to local active-scan scope.[/green]")


@scope_app.command("list")
def scope_list() -> None:
    from public_scanner.scope import load_scope

    entries = load_scope()
    table = Table("Domain", "Authorization note")
    for domain, reason in sorted(entries.items()):
        table.add_row(domain, reason)
    console.print(table if entries else "No authorized targets saved.")


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Domain or URL to inspect.")],
    mode: Annotated[Literal["passive", "active", "deep"], typer.Option(help="Scan profile.")] = "passive",
    output: Annotated[Path, typer.Option(help="Directory for JSON and HTML reports.")] = Path("reports"),
) -> None:
    """Run passive discovery or low-impact active inspection."""
    try:
        domain = normalize_domain(target)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    if mode in ("active", "deep") and not is_in_scope(domain):
        raise typer.BadParameter(
            f"{domain} is not in your local authorization scope. Add it with: "
            f"public-scanner scope add {domain}"
        )

    result = ScanResult(target=domain, mode=mode)
    console.print(Panel.fit("[bold cyan]PUBLIC SCANNER[/bold cyan]\nPublic Information & OSINT Toolkit"))
    console.print(f"[bold]Target:[/bold] {domain}  [bold]Mode:[/bold] {mode}")

    with console.status("Inspecting DNS records..."):
        result.modules.append("dns")
        result.data["dns"] = inspect_dns(domain)

    if mode in ("passive", "deep"):
        try:
            with console.status("Discovering public certificate records..."):
                result.modules.append("certificate_transparency")
                result.data["subdomains"] = discover_subdomains(domain)
        except Exception as exc:
            result.errors.append(f"Certificate Transparency: {exc}")

    if mode in ("active", "deep"):
        try:
            with console.status("Inspecting HTTPS response and security headers..."):
                result.modules.append("http")
                http_data = inspect_http(domain)
                result.data["http"] = http_data
                for item in http_data.get("findings", []):
                    result.findings.append(
                        Finding("http", f"Missing {item['header']}", item["severity"], item["detail"])
                    )
        except Exception as exc:
            result.errors.append(f"HTTP inspection: {exc}")
        try:
            with console.status("Inspecting TLS certificate..."):
                result.modules.append("tls")
                result.data["tls"] = inspect_tls(domain)
        except Exception as exc:
            result.errors.append(f"TLS inspection: {exc}")

    result.completed_at = datetime.now(UTC).isoformat()
    json_path, html_path = write_reports(result.to_dict(), output)
    summary = Table("Item", "Result")
    summary.add_row("Modules", str(len(result.modules)))
    summary.add_row("Subdomains", str(len(result.data.get("subdomains", []))))
    summary.add_row("Findings", str(len(result.findings)))
    summary.add_row("Errors", str(len(result.errors)))
    console.print(summary)
    console.print(f"[green]JSON:[/green] {json_path}")
    console.print(f"[green]HTML:[/green] {html_path}")
