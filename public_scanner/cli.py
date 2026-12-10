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
from public_scanner.scanners.email_scan import (
    build_email_report,
    hibp_lookup_url,
    normalize_email,
)
from public_scanner.scanners.http_scan import inspect_http
from public_scanner.scanners.passive import discover_subdomains
from public_scanner.scanners.phone_scan import (
    build_phone_report,
    mask_phone,
    normalize_phone,
    public_search_urls,
)
from public_scanner.scanners.tls_scan import inspect_tls
from public_scanner.scope import add_scope, is_in_scope
from public_scanner.utils import normalize_domain

app = typer.Typer(
    no_args_is_help=True, help="Public information reconnaissance and asset inspection."
)
scope_app = typer.Typer(
    help="Manage locally authorized targets for active inspection."
)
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
        summary.add_row(
            "CT providers",
            f"{sum(value == 'completed' for value in subdomain_data['providers'].values())}/"
            f"{len(subdomain_data['providers'])} completed",
        )
    summary.add_row("Findings", str(len(result.findings)))
    summary.add_row("Errors", str(len(result.errors)))
    console.print(summary)
    console.print(f"[green]JSON:[/green] {json_path}")
    console.print(f"[green]HTML:[/green] {html_path}")


@app.command("email-check")
def email_check(
    email: Annotated[str, typer.Argument(help="Email milik sendiri yang ingin diperiksa.")],
    open_browser: Annotated[
        bool,
        typer.Option(
            "--open-browser/--no-browser", help="Buka halaman pemeriksaan resmi HIBP."
        ),
    ] = True,
    output: Annotated[Path, typer.Option(help="Direktori laporan JSON.")] = Path("reports"),
) -> None:
    """Buka pemeriksaan email gratis di HIBP dan simpan hasil yang Anda konfirmasi."""
    import webbrowser

    try:
        normalized = normalize_email(email)
        lookup_url = hibp_lookup_url(normalized)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    console.print(Panel.fit("[bold cyan]EMAIL EXPOSURE CHECK[/bold cyan]"))
    console.print(f"Email: {build_email_report(normalized, False)['email']}")
    console.print("[yellow]Pemeriksaan dilakukan di situs resmi Have I Been Pwned.[/yellow]")
    console.print(
        "[dim]Alamat email dikirim ke HIBP melalui browser. "
        "Public-Scanner tidak menerima atau menyimpan alamat lengkap.[/dim]"
    )

    if open_browser:
        opened = webbrowser.open(lookup_url)
        if not opened:
            console.print(f"[yellow]Browser tidak terbuka otomatis. Buka: {lookup_url}[/yellow]")
    else:
        console.print(f"Halaman pemeriksaan: {lookup_url}")

    console.print("Selesaikan pemeriksaan pada halaman HIBP yang terbuka.")
    console.print(
        "[bold]Pilih hasil yang benar-benar kamu lihat di HIBP:[/bold]\n"
        "  found       = satu atau lebih breach ditampilkan\n"
        "  not_found   = HIBP menyatakan tidak ada breach\n"
        "  unknown     = belum bisa memastikan / halaman gagal dibuka"
    )
    status = typer.prompt("Hasil", default="unknown").strip().lower()
    while status not in {"found", "not_found", "unknown"}:
        console.print("[red]Masukkan found, not_found, atau unknown.[/red]")
        status = typer.prompt("Hasil", default="unknown").strip().lower()
    found = True if status == "found" else False if status == "not_found" else None
    breach_details = []
    if found is True:
        count = typer.prompt("Berapa breach yang terlihat? (isi angka)", default="1")
        try:
            total = max(1, min(int(count), 50))
        except ValueError:
            total = 1
        for index in range(total):
            console.print(f"[bold]Detail breach {index + 1}/{total}[/bold]")
            platform = typer.prompt("Nama platform/situs", default="Tidak diketahui")
            breach_date = typer.prompt(
                "Tanggal/tahun breach (jika terlihat)", default="Tidak diketahui"
            )
            data_types = typer.prompt(
                "Jenis data yang terekspos (pisahkan koma; contoh Email, Password)",
                default="Tidak diketahui",
            )
            breach_details.append(
                {
                    "platform": platform.strip(),
                    "date": breach_date.strip(),
                    "exposed_data": [
                        item.strip() for item in data_types.split(",") if item.strip()
                    ],
                }
            )
    notes = typer.prompt("Catatan tambahan (opsional)", default="", show_default=False)
    result = build_email_report(normalized, found, notes)
    result["breaches"] = breach_details

    output.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
    report_path = output / f"email_{digest}.json"
    report_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    if found is True:
        console.print("[bold red]HIBP menampilkan satu atau lebih breach.[/bold red]")
    elif found is False:
        console.print("[green]HIBP menyatakan tidak ada breach yang ditemukan.[/green]")
    else:
        console.print(
            "[yellow]Hasil belum dapat dipastikan; laporan ditandai inconclusive.[/yellow]"
        )
    console.print(
        "[dim]Hasil berdasarkan konfirmasi visual. CLI tidak membaca halaman HIBP "
        "dan tidak memeriksa inbox atau akun email.[/dim]"
    )
    if breach_details:
        table = Table("Platform", "Breach date", "Exposed data")
        for item in breach_details:
            table.add_row(
                item["platform"], item["date"], ", ".join(item["exposed_data"])
            )
        console.print(table)
    console.print(f"[green]JSON:[/green] {report_path}")


# Alias yang lebih mudah diingat untuk pemeriksaan paparan email.
app.command("email-scan")(email_check)


@app.command("phone-check")
def phone_check(
    phone: Annotated[str, typer.Argument(help="Nomor HP milik sendiri dalam format Indonesia.")],
    open_browser: Annotated[
        bool,
        typer.Option("--open-browser/--no-browser", help="Buka pencarian web publik."),
    ] = True,
    output: Annotated[Path, typer.Option(help="Direktori laporan JSON.")] = Path("reports"),
) -> None:
    """Periksa jejak publik nomor HP sendiri melalui pencarian web."""
    import webbrowser

    try:
        normalized = normalize_phone(phone)
        urls = public_search_urls(normalized)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc

    console.print(Panel.fit("[bold cyan]PHONE PUBLIC-FOOTPRINT CHECK[/bold cyan]"))
    console.print(f"Nomor: {mask_phone(normalized)}")
    console.print(
        "[yellow]Pencarian exact-match mengirim nomor ini ke Google dan Bing. "
        "Gunakan hanya nomor milik sendiri atau dengan persetujuan pemilik.[/yellow]"
    )
    if open_browser:
        for label, url in urls.items():
            opened = webbrowser.open_new_tab(url)
            if not opened:
                console.print(f"[yellow]{label}: {url}[/yellow]")
    else:
        for label, url in urls.items():
            console.print(f"{label}: {url}")

    console.print(
        "Periksa hasil pencarian. Ini hanya mencari penyebutan publik, "
        "bukan mengecek pendaftaran akun privat."
    )
    answer = typer.prompt(
        "Apakah ada hasil publik yang relevan? (yes/no/unknown)", default="unknown"
    ).strip().lower()
    while answer not in {"yes", "no", "unknown"}:
        answer = typer.prompt(
            "Masukkan yes, no, atau unknown", default="unknown"
        ).strip().lower()
    found = True if answer == "yes" else False if answer == "no" else None
    platforms = []
    if found is True:
        raw_platforms = typer.prompt(
            "Nama situs/platform yang terlihat (pisahkan koma)"
        )
        platforms = [item.strip() for item in raw_platforms.split(",") if item.strip()]
    notes = typer.prompt("Catatan tambahan (opsional)", default="", show_default=False)
    report = build_phone_report(normalized, found, platforms, notes)

    output.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]
    report_path = output / f"phone_{digest}.json"
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    console.print(f"[bold]Status:[/bold] {report['status']}")
    console.print(f"[bold]Situs yang dicatat:[/bold] {len(platforms)}")
    if platforms:
        table = Table("Public site/platform observed")
        for platform in platforms:
            table.add_row(platform)
        console.print(table)
    console.print(
        "[dim]Tidak mendeteksi akun privat, registrasi WhatsApp/Telegram, "
        "atau memastikan nomor ada di database breach.[/dim]"
    )
    console.print(f"[green]JSON:[/green] {report_path}")


app.command("phone-scan")(phone_check)
