"""Command-line interface."""

import hashlib
import json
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
from public_scanner.scanners.email_scan import check_email_breaches, normalize_email
from public_scanner.scanners.http_scan import inspect_http
from public_scanner.scanners.passive import discover_subdomains
from public_scanner.scanners.phone_scan import check_phone_breaches, mask_phone, normalize_phone
from public_scanner.scanners.tls_scan import inspect_tls
from public_scanner.scope import add_scope, is_in_scope, remove_scope
from public_scanner.utils import normalize_domain

app = typer.Typer(
    no_args_is_help=True, help="Public information reconnaissance and asset inspection."
)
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


@scope_app.command("remove")
def scope_remove(
    domain: Annotated[str, typer.Argument(help="Previously authorized domain to revoke.")],
) -> None:
    try:
        removed = remove_scope(domain)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    if removed:
        console.print(f"[green]Removed [bold]{normalize_domain(domain)}[/bold] from active-scan scope.[/green]")
    else:
        console.print("[yellow]Domain was not present in active-scan scope.[/yellow]")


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
                discovery = discover_subdomains(domain)
                result.data["subdomains"] = discovery
                result.errors.extend(
                    f"Certificate Transparency ({error})" for error in discovery["errors"]
                )
                if discovery["complete"]:
                    console.print("[green]Passive discovery sources completed.[/green]")
                else:
                    console.print(
                        "[yellow]Passive discovery partially completed; "
                        "some providers were unavailable.[/yellow]"
                    )
        except Exception as exc:
            result.errors.append(f"Certificate Transparency: {type(exc).__name__}: {exc}")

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
    subdomain_data = result.data.get("subdomains", {})
    summary.add_row("Subdomains", str(len(subdomain_data.get("hosts", []))))
    if subdomain_data:
        providers = subdomain_data.get("providers", {})
        completed = sum(value == "completed" for value in providers.values())
        summary.add_row("CT providers", f"{completed}/{len(providers)} completed")
    summary.add_row("Findings", str(len(result.findings)))
    summary.add_row("Errors", str(len(result.errors)))
    console.print(summary)
    console.print(f"[green]JSON:[/green] {json_path}")
    console.print(f"[green]HTML:[/green] {html_path}")


def _show_exposure_result(result: dict, identifier_label: str, identifier: str, output: Path) -> None:
    """Display and persist a structured breach-intelligence result."""
    output.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:12]
    report_path = output / f"{identifier_label}_{digest}.json"
    report_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    status = result.get("status", "unknown")
    if status == "breaches_found":
        console.print("[bold red]Known breach records found.[/bold red]")
    elif status == "unsupported":
        console.print("[yellow]Exact-match phone breach lookup is not supported.[/yellow]")
    elif status == "rate_limited":
        console.print("[yellow]Free API rate limit reached; try again later.[/yellow]")
    elif status == "no_public_results":
        console.print("[green]No publicly disclosable records returned by this source.[/green]")
    elif status in ("source_unavailable", "source_error"):
        console.print("[yellow]Automated source unavailable; check your connection and try again.[/yellow]")
    else:
        console.print(f"[yellow]Lookup status: {status}[/yellow]")
    console.print(f"[bold]Source:[/bold] {result.get('source', 'Unknown')}")
    console.print(f"[bold]Message:[/bold] {result.get('message', '')}")

    breaches = result.get("breaches", [])
    if isinstance(breaches, list) and breaches:
        table = Table("Platform", "Domain", "Breach date", "Exposed data", "Verified")
        for item in breaches:
            if not isinstance(item, dict):
                continue
            exposed = item.get("exposed_data") or []
            if isinstance(exposed, str):
                exposed = [exposed]
            if not isinstance(exposed, list):
                exposed = []
            table.add_row(
                str(item.get("title") or item.get("platform") or "Unknown"),
                str(item.get("domain") or "-"),
                str(item.get("breach_date") or "-"),
                ", ".join(str(value) for value in exposed),
                str(item.get("verified")),
            )
        console.print(table)
    if result.get("coverage_note"):
        console.print(f"[dim]{result['coverage_note']}[/dim]")
    console.print(
        "[dim]A missing result does not prove the account/number was never exposed. "
        "Only records available to the selected source can be reported.[/dim]"
    )
    console.print(f"[green]JSON:[/green] {report_path}")


@app.command("email-check")
def email_check(
    email: Annotated[str, typer.Argument(help="Email milik sendiri yang ingin diperiksa.")],
    output: Annotated[Path, typer.Option(help="Direktori laporan JSON.")] = Path("reports"),
) -> None:
    """Check an owned email against the free XposedOrNot breach index."""
    try:
        normalized = normalize_email(email)
        result = check_email_breaches(normalized)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(Panel.fit("[bold cyan]EMAIL BREACH INTELLIGENCE[/bold cyan]"))
    console.print(f"Email: {result['email']}")
    _show_exposure_result(result, "email", normalized, output)


app.command("email-scan")(email_check)


@app.command("phone-check")
def phone_check(
    phone: Annotated[str, typer.Argument(help="Nomor HP milik sendiri dalam format Indonesia.")],
    output: Annotated[Path, typer.Option(help="Direktori laporan JSON.")] = Path("reports"),
) -> None:
    """Validate and mask an owned phone number; exact-match breach lookup is not available."""
    try:
        normalized = normalize_phone(phone)
        result = check_phone_breaches(normalized)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(Panel.fit("[bold cyan]PHONE BREACH INTELLIGENCE[/bold cyan]"))
    console.print(f"Nomor: {mask_phone(normalized)}")
    _show_exposure_result(result, "phone", normalized, output)


app.command("phone-scan")(phone_check)
