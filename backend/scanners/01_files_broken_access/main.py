#!/usr/bin/env python3
# ============================================================
# BAC-Lab Engine — Interface CLI Principale
# Fichier: engine/main.py
#
# DESCRIPTION :
# Point d'entrée unique pour tous les modules d'attaque.
# Interface en ligne de commande (CLI) utilisant Click.
#
# USAGE :
#   python main.py --help
#   python main.py list
#   python main.py scan --target http://172.21.0.10:3000
#   python main.py scan --target http://... --modules idor jwt
#   python main.py scan --modules all --output rapport.json
#   python main.py health --target http://172.21.0.10:3000
#   python main.py report --input scan_result.json --format html
# ============================================================

from __future__ import annotations

import json
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table
from rich.text import Text
from rich import box

# ─── Imports Engine ─────────────────────────────────────────
# Ajouter le dossier parent au path pour les imports relatifs
sys.path.insert(0, str(Path(__file__).parent))

from core.config_loader import get_config, reload_config
from core.logger import setup_logger, get_logger
from core.result_models import GlobalReport, ScanResult, Severity
from modules import MODULE_REGISTRY, MODULE_ALIASES, get_module_class, list_modules

# ─── Console Rich (sortie formatée) ─────────────────────────
console = Console()
log     = get_logger("baclab.cli")

# ─── Banner ASCII ────────────────────────────────────────────
BANNER = """
[bold red]
██████╗  █████╗  ██████╗    ██╗      █████╗ ██████╗
██╔══██╗██╔══██╗██╔════╝    ██║     ██╔══██╗██╔══██╗
██████╔╝███████║██║         ██║     ███████║██████╔╝
██╔══██╗██╔══██║██║         ██║     ██╔══██║██╔══██╗
██████╔╝██║  ██║╚██████╗    ███████╗██║  ██║██████╔╝
╚═════╝ ╚═╝  ╚═╝ ╚═════╝    ╚══════╝╚═╝  ╚═╝╚═════╝
[/bold red]
[dim]Broken Access Control Security Scanner[/dim]
[dim]PFE Cybersécurité — OWASP A01:2025 — Lab Isolé[/dim]
"""

# ============================================================
#  GROUPE PRINCIPAL CLI
# ============================================================

@click.group()
@click.option(
    "--config", "-c",
    type=click.Path(exists=False),
    default=None,
    help="Chemin vers config.yaml (défaut: config/config.yaml)"
)
@click.option(
    "--log-level", "-l",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
    default="INFO",
    help="Niveau de log (défaut: INFO)"
)
@click.option(
    "--log-file",
    type=click.Path(),
    default=None,
    help="Fichier de log (ex: logs/scan.log)"
)
@click.option(
    "--target", "-t",
    default=None,
    help="Override de l'URL cible (ex: http://172.21.0.10:3000)"
)
@click.pass_context
def cli(ctx: click.Context, config: str | None, log_level: str, log_file: str | None, target: str | None):
    """
    \b
    BAC-Lab Security Scanner — PFE Cybersécurité
    ============================================
    Scanner de vulnérabilités Broken Access Control (OWASP A01:2025)
    Environnement : Lab Docker isolé | Usage académique uniquement

    \b
    Commandes disponibles :
      list    → Afficher les modules disponibles
      scan    → Lancer un ou plusieurs modules
      health  → Vérifier la disponibilité de la cible
      report  → Générer un rapport depuis un fichier JSON
    """
    # Afficher le banner
    console.print(BANNER)

    # Demander l'URL cible si non spécifiée
    if not target:
        console.print("\n[bold cyan]🌐 Veuillez entrer l'URL de la cible à scanner :[/bold cyan]")
        target = console.input("[dim]Ex: http://localhost:3000 ou https://example.com > [/dim]")
        if not target.strip():
            console.print("[bold red]❌ URL requise pour continuer.[/bold red]")
            sys.exit(1)
        target = target.strip()

    # Setup du logger
    setup_logger(log_level=log_level, log_file=log_file, verbose=(log_level == "DEBUG"))

    # Charger la configuration
    config_path = Path(config) if config else None
    cfg = reload_config(config_path)

    # Override de la cible si spécifié
    if target:
        cfg._set_nested(["target", "base_url"], target.rstrip("/"))
        console.print(f"[yellow]⚡ Override cible: {target}[/yellow]")

    # Stocker dans le contexte Click
    ctx.ensure_object(dict)
    ctx.obj["config"] = cfg


# ============================================================
#  COMMANDE : list
# ============================================================

@cli.command(name="list")
@click.pass_context
def list_cmd(ctx: click.Context):
    """
    Affiche la liste de tous les modules de sécurité disponibles.

    \b
    Exemple :
      python main.py list
    """
    modules = list_modules()

    table = Table(
        title="📦 Modules BAC-Lab disponibles",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Nom",          style="bold yellow", width=20)
    table.add_column("Alias CLI",    style="green",       width=15)
    table.add_column("Vulnérabilité ciblée",              width=55)
    table.add_column("CWE",          style="dim",         width=10)

    cwe_map = {
        "idor_scanner":    "CWE-639",
        "privesc_prober":  "CWE-285",
        "jwt_analyzer":    "CWE-347",
        "cors_tester":     "CWE-346",
        "force_browser":   "CWE-425",
        "csrf_detector":   "CWE-352",
    }

    for mod in modules:
        aliases_str = ", ".join(mod["aliases"][:2]) if mod["aliases"] else "—"
        table.add_row(
            mod["name"],
            aliases_str,
            mod["description"][:55] + "..." if len(mod["description"]) > 55 else mod["description"],
            cwe_map.get(mod["name"], "—"),
        )

    console.print(table)
    console.print()
    console.print("[dim]Usage: python main.py scan --modules idor jwt cors[/dim]")
    console.print("[dim]       python main.py scan --modules all[/dim]")


# ============================================================
#  COMMANDE : health
# ============================================================

@cli.command()
@click.pass_context
def health(ctx: click.Context):
    """
    Vérifie que la cible est accessible avant de lancer un scan.

    \b
    Exemple :
      python main.py health
      python main.py --target http://192.168.1.100:3000 health
    """
    from core.http_client import HTTPClient

    cfg = ctx.obj["config"]
    console.print(f"\n[bold]🔍 Vérification de la cible...[/bold]")
    console.print(f"   URL : [cyan]{cfg.target_base_url}[/cyan]")

    client = HTTPClient(cfg)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        task = progress.add_task("Connexion en cours...", total=None)

        try:
            import httpx
            response = client._client.get("/", timeout=5)
            progress.update(task, description="Réponse reçue!")
            time.sleep(0.5)

            if response.status_code < 500:
                console.print(f"\n[bold green]✅ Cible accessible![/bold green]")
                console.print(f"   Status : [green]HTTP {response.status_code}[/green]")
                console.print(f"   Server : {response.headers.get('Server', 'Inconnu')}")
                console.print(f"   Content-Type : {response.headers.get('Content-Type', 'Inconnu')}")
            else:
                console.print(f"\n[bold yellow]⚠️  Cible répond mais avec erreur serveur (HTTP {response.status_code})[/bold yellow]")

        except Exception as e:
            progress.update(task, description="Échec de connexion")
            time.sleep(0.3)
            console.print(f"\n[bold red]❌ Cible inaccessible![/bold red]")
            console.print(f"   Erreur : {e}")
            console.print(f"\n[dim]Vérifiez :[/dim]")
            console.print(f"[dim]  1. docker compose ps → tous les services 'healthy'?[/dim]")
            console.print(f"[dim]  2. L'URL est-elle correcte? ({cfg.target_base_url})[/dim]")
            console.print(f"[dim]  3. Le réseau Docker est-il correctement configuré?[/dim]")
            sys.exit(1)

        finally:
            client.close()


# ============================================================
#  COMMANDE : scan
# ============================================================

@cli.command()
@click.option(
    "--modules", "-m",
    multiple=True,
    default=["all"],
    help=(
        "Modules à exécuter. Exemples: --modules idor --modules jwt "
        "| --modules all (tous) "
        "| Alias disponibles: idor, priv, jwt, cors, force, csrf"
    ),
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    default=None,
    help="Fichier de sortie JSON (ex: reports/scan_result.json)"
)
@click.option(
    "--html-report/--no-html-report",
    default=True,
    help="Générer un rapport HTML en plus du JSON (défaut: oui)"
)
@click.option(
    "--stop-on-critical/--no-stop-on-critical",
    default=False,
    help="Arrêter le scan dès qu'un finding CRITICAL est trouvé"
)
@click.pass_context
def scan(
    ctx: click.Context,
    modules: tuple[str, ...],
    output: str | None,
    html_report: bool,
    stop_on_critical: bool,
):
    """
    Lance un scan de sécurité sur la cible configurée.

    \b
    Exemples :
      python main.py scan
      python main.py scan --modules idor
      python main.py scan --modules idor jwt cors
      python main.py scan --modules all --output reports/my_scan.json
      python main.py --target http://192.168.1.50:3000 scan --modules all

    \b
    Modules disponibles :
      all       → Tous les modules
      idor      → IDOR Scanner (CWE-639)
      priv      → Privilege Escalation (CWE-285)
      jwt       → JWT Analyzer (CWE-347)
      cors      → CORS Tester (CWE-346)
      force     → Force Browser (CWE-425)
      csrf      → CSRF Detector (CWE-352)
    """
    cfg        = ctx.obj["config"]
    scan_id    = str(uuid.uuid4())[:8]
    started_at = datetime.now()

    # ─── Résoudre les modules demandés ───────────────────────
    modules_to_run = _resolve_modules(list(modules))

    if not modules_to_run:
        console.print("[bold red]❌ Aucun module valide spécifié.[/bold red]")
        console.print(f"[dim]Modules disponibles: {', '.join(MODULE_REGISTRY.keys())}[/dim]")
        sys.exit(1)

    # ─── Afficher le résumé du scan ──────────────────────────
    _print_scan_header(cfg, scan_id, modules_to_run, started_at)

    # ─── Vérification de la cible ────────────────────────────
    from core.http_client import HTTPClient
    check_client = HTTPClient(cfg)
    if not check_client.is_reachable():
        console.print(f"\n[bold red]❌ ERREUR: Cible inaccessible — {cfg.target_base_url}[/bold red]")
        console.print("[dim]Lancez: python main.py health pour diagnostiquer.[/dim]")
        check_client.close()
        sys.exit(1)
    check_client.close()

    # ─── Rapport global ───────────────────────────────────────
    global_report = GlobalReport(
        target_url=cfg.target_base_url,
        scan_id=scan_id,
    )

    # ─── Exécution des modules ───────────────────────────────
    console.print(f"\n[bold cyan]🚀 Démarrage du scan ({len(modules_to_run)} module(s))...[/bold cyan]\n")

    critical_found = False

    for i, module_name in enumerate(modules_to_run, 1):
        module_class = MODULE_REGISTRY[module_name]
        module_info  = module_class.get_info()

        # Afficher le module en cours
        console.print(
            f"[bold]▶ [{i}/{len(modules_to_run)}] {module_info['display_name']}[/bold]"
        )
        console.rule(style="dim")

        # Instancier et exécuter le module
        try:
            module_instance = module_class(config=cfg)
            result: ScanResult = module_instance.run()

            global_report.scan_results.append(result)
            global_report.modules_run.append(module_name)

            # Afficher les résultats du module
            _print_module_result(result)

            # Vérifier si on doit arrêter sur CRITICAL
            if stop_on_critical and result.critical_count > 0:
                console.print(
                    f"\n[bold red]🛑 ARRÊT: Finding CRITICAL détecté "
                    f"(--stop-on-critical activé)[/bold red]"
                )
                critical_found = True
                break

        except KeyboardInterrupt:
            console.print("\n[yellow]⚠️  Scan interrompu par l'utilisateur.[/yellow]")
            break

        except Exception as e:
            console.print(f"[bold red]❌ Erreur module {module_name}: {e}[/bold red]")
            log.error(f"Erreur module {module_name}", exc_info=True)

        console.print()

    # ─── Finalisation ────────────────────────────────────────
    completed_at = datetime.now()
    global_report.completed_at = completed_at.isoformat()
    global_report.total_duration_seconds = (
        completed_at - started_at
    ).total_seconds()

    # ─── Afficher le résumé final ────────────────────────────
    _print_global_summary(global_report)

    # ─── Sauvegarder le rapport JSON ─────────────────────────
    json_path = _save_json_report(global_report, output, cfg)

    # ─── Générer le rapport HTML ──────────────────────────────
    if html_report and json_path:
        html_path = _generate_html_report(global_report, json_path)
        if html_path:
            console.print(f"\n[bold green]📄 Rapport HTML : {html_path}[/bold green]")

    console.print(f"\n[bold green]✅ Scan terminé en {global_report.total_duration_seconds:.1f}s[/bold green]")

    # Code de retour : 1 si des vulnérabilités critiques
    if critical_found or any(r.critical_count > 0 for r in global_report.scan_results):
        sys.exit(2)  # Exit code 2 = vulnérabilités critiques trouvées


# ============================================================
#  COMMANDE : report
# ============================================================

@cli.command()
@click.option(
    "--input", "-i",
    type=click.Path(exists=True),
    required=True,
    help="Fichier JSON de résultats (généré par la commande scan)"
)
@click.option(
    "--format", "-f",
    type=click.Choice(["html", "json", "table"]),
    default="html",
    help="Format du rapport de sortie (défaut: html)"
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    default=None,
    help="Fichier de sortie (défaut: même nom que l'input)"
)
@click.pass_context
def report(ctx: click.Context, input: str, format: str, output: str | None):
    """
    Génère un rapport depuis un fichier JSON de résultats de scan.

    \b
    Exemple :
      python main.py report --input reports/scan_abc123.json --format html
      python main.py report --input scan.json --format table
    """
    try:
        with open(input, "r", encoding="utf-8") as f:
            data = json.load(f)

        global_report = GlobalReport(**data)

        if format == "table":
            _print_global_summary(global_report)

        elif format == "html":
            input_path = Path(input)
            out_path   = Path(output) if output else input_path.with_suffix(".html")
            _generate_html_report(global_report, input_path, out_path)
            console.print(f"[bold green]✅ Rapport HTML généré: {out_path}[/bold green]")

        elif format == "json":
            out_path = Path(output) if output else Path(input)
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(global_report.to_json())
            console.print(f"[bold green]✅ JSON reformaté: {out_path}[/bold green]")

    except Exception as e:
        console.print(f"[bold red]❌ Erreur génération rapport: {e}[/bold red]")
        log.error("Erreur report command", exc_info=True)
        sys.exit(1)


# ============================================================
#  FONCTIONS UTILITAIRES PRIVÉES
# ============================================================

def _resolve_modules(requested: list[str]) -> list[str]:
    """
    Résout la liste des modules demandés par l'utilisateur.
    Gère les alias et la valeur spéciale 'all'.
    """
    if "all" in requested:
        return list(MODULE_REGISTRY.keys())

    resolved: list[str] = []
    for name in requested:
        # Résoudre l'alias
        full_name = MODULE_ALIASES.get(name.lower(), name.lower())

        if full_name in MODULE_REGISTRY:
            resolved.append(full_name)
        else:
            console.print(f"[yellow]⚠️  Module inconnu: '{name}' — ignoré[/yellow]")

    # Dédupliquer en préservant l'ordre
    seen: set[str] = set()
    unique: list[str] = []
    for m in resolved:
        if m not in seen:
            seen.add(m)
            unique.append(m)

    return unique


def _print_scan_header(cfg, scan_id: str, modules: list[str], started_at: datetime) -> None:
    """Affiche l'en-tête du scan avec les paramètres."""
    panel_content = (
        f"[bold]🎯 Cible    :[/bold] [cyan]{cfg.target_base_url}[/cyan]\n"
        f"[bold]🔑 Scan ID  :[/bold] [dim]{scan_id}[/dim]\n"
        f"[bold]📅 Date     :[/bold] {started_at.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"[bold]📦 Modules  :[/bold] {', '.join(modules)}\n"
        f"[bold]⏱️  Timeout  :[/bold] {cfg.http_timeout}s par requête\n"
        f"[bold]🔄 Retries  :[/bold] {cfg.http_max_retries} tentatives\n"
    )
    console.print(Panel(
        panel_content,
        title="[bold cyan]⚙️  Configuration du Scan[/bold cyan]",
        border_style="cyan",
    ))


def _print_module_result(result: ScanResult) -> None:
    """Affiche le résumé des résultats d'un module."""
    if not result.findings:
        console.print(f"  [green]✓ Aucune vulnérabilité détectée[/green]")
        console.print(f"  [dim]{result.requests_made} requêtes | {result.duration_seconds:.1f}s[/dim]")
        return

    # Table des findings
    table = Table(
        box=box.SIMPLE,
        show_header=True,
        header_style="bold",
        padding=(0, 1),
    )
    table.add_column("Sévérité",  width=10)
    table.add_column("Titre",     width=50)
    table.add_column("Endpoint",  width=40)
    table.add_column("CWE",       width=10)

    for finding in result.findings:
        sev_text = Text(
            f"{finding.severity.emoji()} {finding.severity.value.upper()}",
            style=finding.severity.color()
        )
        table.add_row(
            sev_text,
            finding.title[:48] + ".." if len(finding.title) > 48 else finding.title,
            finding.endpoint[-38:] if len(finding.endpoint) > 38 else finding.endpoint,
            finding.cwe_id,
        )

    console.print(table)
    console.print(
        f"  [dim]Total: {result.total_findings} findings | "
        f"{result.requests_made} requêtes | "
        f"{result.duration_seconds:.1f}s[/dim]"
    )


def _print_global_summary(report: GlobalReport) -> None:
    """Affiche le résumé global de tous les modules."""
    all_findings = report.all_findings

    console.rule("[bold cyan]📊 RÉSUMÉ GLOBAL DU SCAN[/bold cyan]")

    # Stats par sévérité
    by_severity = report.findings_by_severity

    severity_table = Table(box=box.ROUNDED, show_header=True, header_style="bold")
    severity_table.add_column("Sévérité", width=15)
    severity_table.add_column("Nombre",   width=10, justify="center")
    severity_table.add_column("Barre",    width=30)

    max_count = max((len(v) for v in by_severity.values()), default=1)

    severity_colors = {
        "critical": ("bold red",   "🔴"),
        "high":     ("red",        "🟠"),
        "medium":   ("yellow",     "🟡"),
        "low":      ("blue",       "🔵"),
        "info":     ("green",      "🟢"),
    }

    for sev, findings in by_severity.items():
        color, emoji = severity_colors[sev]
        count = len(findings)
        bar   = "█" * int(25 * count / max_count) if count > 0 else ""

        severity_table.add_row(
            Text(f"{emoji} {sev.upper()}", style=color),
            Text(str(count), style=color if count > 0 else "dim"),
            Text(bar, style=color),
        )

    console.print(severity_table)

    # Stats générales
    total_requests = sum(r.requests_made for r in report.scan_results)

    console.print(Panel(
        f"[bold]📌 Total findings  :[/bold] {report.total_findings}\n"
        f"[bold]🔴 Critiques        :[/bold] [bold red]{len(by_severity['critical'])}[/bold red]\n"
        f"[bold]🟠 Élevés           :[/bold] [red]{len(by_severity['high'])}[/red]\n"
        f"[bold]🟡 Moyens           :[/bold] [yellow]{len(by_severity['medium'])}[/yellow]\n"
        f"[bold]📦 Modules exécutés :[/bold] {len(report.modules_run)}\n"
        f"[bold]🌐 Requêtes totales :[/bold] {total_requests}\n"
        f"[bold]⏱️  Durée totale     :[/bold] {report.total_duration_seconds:.1f}s",
        title="[bold]📈 Statistiques Globales[/bold]",
        border_style="cyan",
    ))

    # Top findings critiques
    critical = by_severity.get("critical", [])
    if critical:
        console.print("\n[bold red]🔴 FINDINGS CRITIQUES — Action immédiate requise :[/bold red]")
        for f in critical:
            console.print(
                f"  [red]•[/red] [{f.module_name}] {f.title}\n"
                f"    [dim]→ {f.endpoint}[/dim]\n"
                f"    [dim]→ Correction: {f.remediation[:100]}...[/dim]"
            )


def _save_json_report(
    report: GlobalReport,
    output: str | None,
    cfg,
) -> Path | None:
    """Sauvegarde le rapport global au format JSON."""
    try:
        if output:
            json_path = Path(output)
        else:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            json_path = cfg.reports_dir / f"scan_{report.scan_id}_{timestamp}.json"

        json_path.parent.mkdir(parents=True, exist_ok=True)

        with open(json_path, "w", encoding="utf-8") as f:
            f.write(report.to_json())

        console.print(f"\n[bold green]💾 Rapport JSON : {json_path}[/bold green]")
        return json_path

    except Exception as e:
        console.print(f"[yellow]⚠️  Impossible de sauvegarder le rapport JSON: {e}[/yellow]")
        return None


def _generate_html_report(
    report: GlobalReport,
    json_path: Path,
    html_path: Path | None = None,
) -> Path | None:
    """
    Génère un rapport HTML depuis le GlobalReport.
    Template Jinja2 intégré.
    """
    try:
        from jinja2 import Template

        if not html_path:
            html_path = json_path.with_suffix(".html")

        # Template HTML intégré (pas de fichier externe nécessaire)
        template_str = """<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BAC-Lab Security Report — {{ report.scan_id }}</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }
        .container { max-width: 1200px; margin: 0 auto; padding: 2rem; }
        header { background: linear-gradient(135deg, #161b22, #21262d); border: 1px solid #30363d; border-radius: 12px; padding: 2rem; margin-bottom: 2rem; }
        h1 { color: #f85149; font-size: 2rem; margin-bottom: 0.5rem; }
        .meta { color: #8b949e; font-size: 0.9rem; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
        .stat-card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.5rem; text-align: center; }
        .stat-number { font-size: 2.5rem; font-weight: bold; }
        .critical .stat-number { color: #f85149; }
        .high .stat-number { color: #f0883e; }
        .medium .stat-number { color: #e3b341; }
        .low .stat-number { color: #58a6ff; }
        .info .stat-number { color: #3fb950; }
        .stat-label { color: #8b949e; font-size: 0.85rem; margin-top: 0.25rem; }
        .findings-section { margin-bottom: 2rem; }
        h2 { color: #f0f6fc; border-bottom: 1px solid #30363d; padding-bottom: 0.5rem; margin-bottom: 1rem; }
        .finding-card { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.5rem; margin-bottom: 1rem; border-left: 4px solid #30363d; }
        .finding-card.critical { border-left-color: #f85149; }
        .finding-card.high { border-left-color: #f0883e; }
        .finding-card.medium { border-left-color: #e3b341; }
        .finding-card.low { border-left-color: #58a6ff; }
        .finding-card.info { border-left-color: #3fb950; }
        .finding-title { font-size: 1.1rem; font-weight: bold; color: #f0f6fc; margin-bottom: 0.5rem; }
        .finding-meta { display: flex; gap: 1rem; flex-wrap: wrap; margin-bottom: 0.75rem; }
        .badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 12px; font-size: 0.75rem; font-weight: bold; }
        .badge.critical { background: #3d0a0a; color: #f85149; }
        .badge.high { background: #3d1f0a; color: #f0883e; }
        .badge.medium { background: #3d2e0a; color: #e3b341; }
        .badge.low { background: #0a1f3d; color: #58a6ff; }
        .badge.info { background: #0a2e1f; color: #3fb950; }
        .finding-endpoint { font-family: monospace; background: #0d1117; padding: 0.5rem; border-radius: 4px; font-size: 0.85rem; color: #79c0ff; margin-bottom: 0.75rem; }
        .finding-desc, .finding-evidence, .finding-remediation { font-size: 0.9rem; margin-bottom: 0.5rem; }
        .label { color: #8b949e; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 0.25rem; }
        .evidence-box { background: #0d1117; border: 1px solid #30363d; border-radius: 4px; padding: 0.75rem; font-family: monospace; font-size: 0.8rem; white-space: pre-wrap; color: #e3b341; max-height: 200px; overflow-y: auto; }
        .remediation-box { background: #0a2e1f; border: 1px solid #3fb950; border-radius: 4px; padding: 0.75rem; font-size: 0.85rem; color: #3fb950; }
        footer { text-align: center; color: #8b949e; font-size: 0.8rem; margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #30363d; }
    </style>
</head>
<body>
<div class="container">
    <header>
        <h1>🔒 BAC-Lab Security Report</h1>
        <div class="meta">
            <div>Scan ID: <strong>{{ report.scan_id }}</strong></div>
            <div>Cible: <strong>{{ report.target_url }}</strong></div>
            <div>Date: {{ report.started_at[:19].replace('T', ' ') }}</div>
            <div>Modules: {{ report.modules_run|join(', ') }}</div>
            <div>Durée: {{ "%.1f"|format(report.total_duration_seconds) }}s</div>
        </div>
    </header>

    <div class="stats-grid">
        {% set by_sev = namespace(critical=0, high=0, medium=0, low=0, info=0) %}
        {% for r in report.scan_results %}{% for f in r.findings %}
            {% if f.severity == 'critical' %}{% set by_sev.critical = by_sev.critical + 1 %}
            {% elif f.severity == 'high' %}{% set by_sev.high = by_sev.high + 1 %}
            {% elif f.severity == 'medium' %}{% set by_sev.medium = by_sev.medium + 1 %}
            {% elif f.severity == 'low' %}{% set by_sev.low = by_sev.low + 1 %}
            {% elif f.severity == 'info' %}{% set by_sev.info = by_sev.info + 1 %}
            {% endif %}
        {% endfor %}{% endfor %}
        <div class="stat-card critical"><div class="stat-number">{{ by_sev.critical }}</div><div class="stat-label">🔴 Critiques</div></div>
        <div class="stat-card high"><div class="stat-number">{{ by_sev.high }}</div><div class="stat-label">🟠 Élevés</div></div>
        <div class="stat-card medium"><div class="stat-number">{{ by_sev.medium }}</div><div class="stat-label">🟡 Moyens</div></div>
        <div class="stat-card low"><div class="stat-number">{{ by_sev.low }}</div><div class="stat-label">🔵 Faibles</div></div>
        <div class="stat-card info"><div class="stat-number">{{ by_sev.info }}</div><div class="stat-label">🟢 Info</div></div>
    </div>

    {% for result in report.scan_results %}
    {% if result.findings %}
    <div class="findings-section">
        <h2>📦 {{ result.module_name }} ({{ result.findings|length }} findings)</h2>
        {% for finding in result.findings %}
        <div class="finding-card {{ finding.severity }}">
            <div class="finding-title">{{ finding.title }}</div>
            <div class="finding-meta">
                <span class="badge {{ finding.severity }}">{{ finding.severity.upper() }}</span>
                <span class="badge" style="background:#1f2937; color:#9ca3af;">{{ finding.cwe_id }}</span>
                <span class="badge" style="background:#1f2937; color:#9ca3af;">{{ finding.method }} </span>
            </div>
            <div class="finding-endpoint">{{ finding.endpoint }}</div>
            <div class="label">Description</div>
            <div class="finding-desc">{{ finding.description }}</div>
            {% if finding.evidence %}
            <div class="label" style="margin-top:0.75rem;">Evidence</div>
            <div class="evidence-box">{{ finding.evidence }}</div>
            {% endif %}
            <div class="label" style="margin-top:0.75rem;">Remédiation</div>
            <div class="remediation-box">{{ finding.remediation }}</div>
        </div>
        {% endfor %}
    </div>
    {% endif %}
    {% endfor %}

    <footer>
        BAC-Lab Security Platform — PFE Cybersécurité — OWASP A01:2025 — Usage académique
    </footer>
</div>
</body>
</html>"""

        template  = Template(template_str)
        html_content = template.render(report=report)

        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        return html_path

    except ImportError:
        console.print("[yellow]⚠️  Jinja2 non installé — rapport HTML ignoré. pip install jinja2[/yellow]")
        return None
    except Exception as e:
        console.print(f"[yellow]⚠️  Erreur génération HTML: {e}[/yellow]")
        return None


# ============================================================
#  POINT D'ENTRÉE
# ============================================================

if __name__ == "__main__":
    cli(obj={})
