#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     INTEGRITY-LAB ENGINE — CLI Interface                        ║
║     A08:2025 Software & Data Integrity Failures                 ║
║     PFE Cybersécurité — Environnement de test isolé             ║
║     Usage: python main.py [COMMAND] [OPTIONS]                   ║
╚══════════════════════════════════════════════════════════════════╝

Commandes disponibles :
  scan     — Lancer un scan complet ou sélectif
  modules  — Lister les modules disponibles
  report   — Générer un rapport depuis les résultats JSON
  check    — Vérifier la connectivité vers la cible

Exemples :
  python main.py scan --target http://localhost:3000 --all
  python main.py scan --target http://localhost:3000 --modules deserial mass_assign
  python main.py scan --modules supply_chain --config config/config.yaml
  python main.py modules
  python main.py check --target http://localhost:3000
  python main.py report --input results/scan_xxx.json --format html
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
import datetime
from pathlib import Path
from typing import Optional

# ─── Assurer que le dossier engine/ est dans le path ──────────────
sys.path.insert(0, str(Path(__file__).parent))

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.live import Live
from rich.text import Text
from rich.tree import Tree
from rich import box

from core.config_loader import load_config, EngineConfig
from core.logger import setup_logging, get_logger
from core.result_models import ScanResult, ModuleResult, ScanStatus, Severity
from modules import MODULE_REGISTRY, MODULE_META

# ─── Console Rich globale ─────────────────────────────────────────
console = Console()
log = get_logger("bac-lab.cli")

# ─── Couleurs Severity ─────────────────────────────────────────────
SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "blue",
    Severity.INFO:     "cyan",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH:     "🟠",
    Severity.MEDIUM:   "🟡",
    Severity.LOW:      "🔵",
    Severity.INFO:     "⚪",
}


# ═══════════════════════════════════════════════════════════════════
# BANNER
# ═══════════════════════════════════════════════════════════════════

def print_banner() -> None:
    banner = """
[bold cyan]██╗███╗   ██╗████████╗███████╗ ██████╗ ██████╗ ██╗████████╗██╗   ██╗[/bold cyan]
[bold cyan]██║████╗  ██║╚══██╔══╝██╔════╝██╔════╝ ██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝[/bold cyan]
[bold cyan]██║██╔██╗ ██║   ██║   █████╗  ██║  ███╗██████╔╝██║   ██║    ╚████╔╝ [/bold cyan]
[bold cyan]██║██║╚██╗██║   ██║   ██╔══╝  ██║   ██║██╔══██╗██║   ██║     ╚██╔╝  [/bold cyan]
[bold cyan]██║██║ ╚████║   ██║   ███████╗╚██████╔╝██║  ██║██║   ██║      ██║   [/bold cyan]
[bold cyan]╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝   [/bold cyan]

[dim]   A08:2025 Software & Data Integrity Failures — Security Engine v1.0[/dim]
[dim]   PFE Cybersécurité — Environnement de test isolé[/dim]
"""
    console.print(Panel(banner, border_style="cyan", padding=(0, 2)))


# ═══════════════════════════════════════════════════════════════════
# CLI GROUP
# ═══════════════════════════════════════════════════════════════════

@click.group()
@click.version_option(version="1.0.0", prog_name="BAC-Lab Engine")
@click.option(
    "--config", "-c",
    default="config/config.yaml",
    help="Chemin vers le fichier de configuration",
    show_default=True,
)
@click.option(
    "--log-level", "-l",
    default="INFO",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
    help="Niveau de log",
    show_default=True,
)
@click.option(
    "--log-file",
    default=None,
    help="Fichier de log (optionnel)",
)
@click.option(
    "--json-logs",
    is_flag=True,
    default=False,
    help="Logs en format JSON (pour ELK/Wazuh)",
)
@click.pass_context
def cli(ctx: click.Context, config: str, log_level: str, log_file: Optional[str], json_logs: bool):
    """
    Integrity-Lab Security Engine — A08:2025 Software & Data Integrity Failures

    \b
    Environnement : Lab isolé (Docker) — Usage académique uniquement
    Cible par défaut : http://localhost:3000 (VulnApp)
    """
    ctx.ensure_object(dict)

    # Setup logging
    setup_logging(level=log_level, log_file=log_file, json_output=json_logs)

    # Charger la config
    try:
        cfg = load_config(config_path=config, force_reload=True)
        ctx.obj["config"] = cfg
        ctx.obj["config_path"] = config
    except Exception as e:
        console.print(f"[red]❌ Erreur de configuration : {e}[/red]")
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : modules
# ═══════════════════════════════════════════════════════════════════

@cli.command("modules")
@click.pass_context
def list_modules(ctx: click.Context):
    """Affiche la liste de tous les modules disponibles."""
    print_banner()

    table = Table(
        title="🔧 Modules de Sécurité Disponibles",
        box=box.ROUNDED,
        border_style="cyan",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("ID",          style="bold white", width=14)
    table.add_column("Nom",         style="bold",       width=22)
    table.add_column("Description",                     width=38)
    table.add_column("CWE",         style="yellow",     width=12)
    table.add_column("Statut",      style="green",      width=10)

    for module_id, meta in MODULE_META.items():
        table.add_row(
            f"[bold]{module_id}[/bold]",
            meta["name"],
            meta["description"],
            meta["cwe"],
            "✅ Actif",
        )

    console.print()
    console.print(table)
    console.print()
    console.print("[dim]Usage : python main.py scan --modules idor jwt cors[/dim]")
    console.print("[dim]Usage : python main.py scan --all[/dim]")


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : interactive (scan simplifié)
# ═══════════════════════════════════════════════════════════════════

@cli.command("go")
@click.pass_context
def interactive_scan(ctx: click.Context):
    """Scan interactif simple - entrez l'URL et choisissez les modules."""
    print_banner()
    
    console.print("\n[bold cyan]🚀 Scan Interactif Simplifié[/bold cyan]\n")
    
    # Demander l'URL de la cible
    target_url = click.prompt("🎯 URL de la cible", 
                            default=ctx.obj["config"].target.base_url,
                            type=str)
    
    # Mettre à jour la config
    ctx.obj["config"].target.base_url = target_url
    
    # Afficher les modules disponibles
    console.print("\n[bold]📋 Modules disponibles :[/bold]")
    for i, (module_id, meta) in enumerate(MODULE_META.items(), 1):
        console.print(f"  {i}. [cyan]{module_id}[/cyan] - {meta['name']}")
    
    console.print("\n  0. [bold green]TOUS les modules[/bold green]")
    
    # Demander le choix des modules
    choice = click.prompt("\n🔧 Choisissez les modules (numéro séparés par des virgules, ou 0 pour tout)", 
                         type=str)
    
    if choice.strip() == "0":
        modules_to_scan = list(MODULE_META.keys())
        console.print(f"[green]✅ Scan de tous les {len(modules_to_scan)} modules[/green]")
    else:
        try:
            indices = [int(x.strip()) - 1 for x in choice.split(",")]
            modules_list = list(MODULE_META.keys())
            modules_to_scan = [modules_list[i] for i in indices if 0 <= i < len(modules_list)]
            console.print(f"[green]✅ Modules sélectionnés : {', '.join(modules_to_scan)}[/green]")
        except (ValueError, IndexError):
            console.print("[red]❌ Choix invalide, utilisation de tous les modules[/red]")
            modules_to_scan = list(MODULE_META.keys())
    
    # Lancer le scan
    console.print(f"\n[bold yellow]🔍 Lancement du scan sur : {target_url}[/bold yellow]\n")
    
    try:
        import subprocess
        import sys
        
        # Construire la commande
        if len(modules_to_scan) == len(MODULE_META.keys()):
            # Si tous les modules sont sélectionnés, utiliser --all
            cmd = [sys.executable, "main.py", "scan", "--target", target_url, "--all"]
            console.print("[cyan]🔄 Exécution avec --all...[/cyan]")
        else:
            # Sinon, passer chaque module individuellement
            cmd = [sys.executable, "main.py", "scan", "--target", target_url]
            for module in modules_to_scan:
                cmd.extend(["--modules", module])
            console.print(f"[cyan]🔄 Exécution avec modules : {', '.join(modules_to_scan)}...[/cyan]")
        
        # Exécuter la commande
        result = subprocess.run(cmd, cwd=str(Path(__file__).parent), capture_output=False)
        
        # Vérifier si des résultats ont été générés même avec un code d'erreur
        results_dir = Path(__file__).parent / "results"
        recent_results = []
        
        if results_dir.exists():
            # Chercher les fichiers JSON récents (dernières 5 minutes)
            import time
            current_time = time.time()
            for json_file in results_dir.glob("scan_*.json"):
                if current_time - json_file.stat().st_mtime < 300:  # 5 minutes
                    recent_results.append(json_file)
        
        if recent_results:
            console.print("\n[green]✅ Scan terminé avec succès[/green]")
            console.print(f"[dim]📁 Résultats sauvegardés : {recent_results[-1].name}[/dim]")
        elif result.returncode == 0:
            console.print("\n[green]✅ Scan terminé avec succès[/green]")
        else:
            console.print(f"\n[red]❌ Erreur lors du scan (code: {result.returncode})[/red]")
            
    except Exception as e:
        console.print(f"[red]❌ Erreur lors du scan : {e}[/red]")
        # En cas d'erreur, afficher la commande manuelle à utiliser
        if len(modules_to_scan) == len(MODULE_META.keys()):
            console.print(f"\n[dim]💡 Commande manuelle : python main.py scan --target {target_url} --all[/dim]")
        else:
            modules_str = " ".join([f"--modules {m}" for m in modules_to_scan])
            console.print(f"\n[dim]💡 Commande manuelle : python main.py scan --target {target_url} {modules_str}[/dim]")


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : check
# ═══════════════════════════════════════════════════════════════════

@cli.command("check")
@click.option("--target", "-t", default=None, help="URL de la cible (override config)")
@click.pass_context
def check_target(ctx: click.Context, target: Optional[str]):
    """Vérifie la connectivité et l'état de la cible."""
    print_banner()
    cfg: EngineConfig = ctx.obj["config"]

    if target:
        cfg.target.base_url = target

    console.print(f"\n[cyan]🔍 Vérification de la cible : {cfg.target.base_url}[/cyan]\n")

    import requests
    import urllib3
    urllib3.disable_warnings()

    checks = [
        ("Connexion réseau",       f"{cfg.target.base_url}/",              "GET"),
        ("Health endpoint",        f"{cfg.target.base_url}/health",        "GET"),
        ("API racine",             f"{cfg.target.base_url}/api",           "GET"),
        ("Endpoint d'auth",        f"{cfg.target.base_url}/api/auth/login","POST"),
    ]

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    table.add_column("Check",   width=25)
    table.add_column("URL",     width=45)
    table.add_column("Status",  width=10)
    table.add_column("Résultat",width=15)

    all_ok = True
    for check_name, url, method in checks:
        try:
            resp = requests.request(
                method, url,
                timeout=cfg.target.timeout,
                verify=False,
                json={} if method == "POST" else None,
            )
            status = resp.status_code
            if status < 500:
                result = f"[green]✅ {status}[/green]"
            else:
                result = f"[red]❌ {status}[/red]"
                all_ok = False
        except requests.ConnectionError:
            result = "[red]❌ OFFLINE[/red]"
            status = "N/A"
            all_ok = False
        except Exception as e:
            result = f"[yellow]⚠ {str(e)[:20]}[/yellow]"
            status = "ERR"
            all_ok = False

        table.add_row(check_name, url, str(status), result)

    console.print(table)

    if all_ok:
        console.print("\n[bold green]✅ Cible opérationnelle — Prêt à scanner[/bold green]\n")
    else:
        console.print("\n[bold red]❌ Certains checks ont échoué — Vérifier la cible[/bold red]\n")
        console.print("[dim]Conseil : Démarrer VulnBank avec `docker compose up target-app`[/dim]\n")


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : scan
# ═══════════════════════════════════════════════════════════════════

@cli.command("scan")
@click.option(
    "--target", "-t",
    default=None,
    help="URL de la cible (override config.yaml)",
)
@click.option(
    "--modules", "-m",
    multiple=True,
    type=click.Choice(list(MODULE_REGISTRY.keys()), case_sensitive=False),
    help="Modules à exécuter (peut être répété)",
)
@click.option(
    "--all", "run_all",
    is_flag=True,
    default=False,
    help="Exécuter tous les modules",
)
@click.option(
    "--output", "-o",
    default=None,
    help="Fichier de sortie JSON (ex: results/scan.json)",
)
@click.option(
    "--format", "output_format",
    default="console",
    type=click.Choice(["console", "json", "html", "all"]),
    help="Format de sortie",
    show_default=True,
)
@click.option(
    "--scan-id",
    default=None,
    help="ID du scan (auto-généré si absent)",
)
@click.option(
    "--delay",
    default=None,
    type=float,
    help="Délai entre requêtes en secondes (override config)",
)
@click.option(
    "--no-banner",
    is_flag=True,
    default=False,
    help="Masquer le banner de démarrage",
)
@click.pass_context
def run_scan(
    ctx: click.Context,
    target: Optional[str],
    modules: tuple,
    run_all: bool,
    output: Optional[str],
    output_format: str,
    scan_id: Optional[str],
    delay: Optional[float],
    no_banner: bool,
):
    """
    Lance un scan de sécurité contre la cible.

    \b
    Exemples :
      python main.py scan --all
      python main.py scan --modules deserial mass_assign --target http://192.168.100.20:3000
      python main.py scan --all --format html --output results/rapport.html
    """
    if not no_banner:
        print_banner()

    cfg: EngineConfig = ctx.obj["config"]

    # ── Override configuration ───────────────────
    if target:
        cfg.target.base_url = target
    if delay is not None:
        cfg.scan.delay_between_requests = delay

    # ── Validation des modules ───────────────────
    if not modules and not run_all:
        console.print("[red]❌ Spécifie au moins un module (--modules idor) ou utilise --all[/red]")
        console.print("[dim]   python main.py modules  — pour voir les modules disponibles[/dim]")
        sys.exit(1)

    selected_modules = list(MODULE_REGISTRY.keys()) if run_all else list(modules)

    # ── Génération de l'ID de scan ───────────────
    scan_id = scan_id or str(uuid.uuid4())[:8]

    # ── Affichage du plan ─────────────────────────
    _print_scan_header(cfg, selected_modules, scan_id)

    # ── Confirmation interactif ───────────────────
    if not click.confirm("\n[?] Lancer le scan ?", default=True):
        console.print("[yellow]Annulé.[/yellow]")
        return

    console.print()

    # ── Initialisation du résultat global ────────
    scan_result = ScanResult(
        scan_id=scan_id,
        target_url=cfg.target.base_url,
        status=ScanStatus.RUNNING,
    )

    # ══ BOUCLE PRINCIPALE ══════════════════════
    for module_key in selected_modules:
        module_class = MODULE_REGISTRY[module_key]
        module_meta  = MODULE_META[module_key]

        _print_module_header(module_key, module_meta)

        # Callback de progression pour les logs live
        def progress_callback(message: str, current: int, total: int):
            if total > 0:
                pct = int((current / total) * 100)
                console.print(
                    f"  [dim]→ [{pct:3d}%] {message[:70]}[/dim]",
                    highlight=False,
                )
            else:
                console.print(f"  [dim]→ {message[:75]}[/dim]", highlight=False)

        # Instancier et exécuter le module
        module_instance = module_class(
            config=cfg,
            scan_id=scan_id,
            progress_callback=progress_callback,
        )

        start = time.perf_counter()
        module_result: ModuleResult = module_instance.execute()
        elapsed_ms = int((time.perf_counter() - start) * 1000)

        # Ajouter au résultat global
        scan_result.modules_run.append(module_result)

        # Afficher les findings du module
        _print_module_results(module_result, elapsed_ms)

    # ══ FIN DU SCAN ════════════════════════════
    scan_result.status = ScanStatus.COMPLETED
    scan_result.completed_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    # ── Résumé final ─────────────────────────────
    _print_scan_summary(scan_result)

    # ── Sauvegarde des résultats ──────────────────
    output_path = _save_results(scan_result, output, output_format, cfg)

    if output_path:
        console.print(f"\n[green]💾 Résultats sauvegardés : {output_path}[/green]")

    # ── Code de sortie selon les findings ────────
    critical_count = sum(
        1 for f in scan_result.all_findings
        if f.severity == Severity.CRITICAL
    )
    sys.exit(1 if critical_count > 0 else 0)


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : report
# ═══════════════════════════════════════════════════════════════════

@cli.command("report")
@click.option("--input", "-i", "input_file", required=True, help="Fichier JSON de résultats")
@click.option(
    "--format", "fmt",
    default="html",
    type=click.Choice(["html", "json", "txt"]),
    help="Format de rapport",
)
@click.option("--output", "-o", default=None, help="Fichier de sortie")
@click.pass_context
def generate_report(ctx: click.Context, input_file: str, fmt: str, output: Optional[str]):
    """Génère un rapport depuis un fichier JSON de résultats."""
    console.print(f"\n[cyan]📄 Génération du rapport depuis : {input_file}[/cyan]\n")

    try:
        with open(input_file, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        console.print(f"[red]❌ Erreur de lecture : {e}[/red]")
        sys.exit(1)

    if fmt == "html":
        output_path = output or input_file.replace(".json", ".html")
        _generate_html_report(data, output_path)
        console.print(f"[green]✅ Rapport HTML : {output_path}[/green]")

    elif fmt == "txt":
        output_path = output or input_file.replace(".json", ".txt")
        _generate_txt_report(data, output_path)
        console.print(f"[green]✅ Rapport texte : {output_path}[/green]")

    elif fmt == "json":
        console.print(json.dumps(data, indent=2, ensure_ascii=False))


# ═══════════════════════════════════════════════════════════════════
# HELPERS D'AFFICHAGE
# ═══════════════════════════════════════════════════════════════════

def _print_scan_header(cfg: EngineConfig, modules: list[str], scan_id: str) -> None:
    """Affiche l'en-tête du scan avec les paramètres."""
    console.print(Panel(
        f"[bold]🎯 Cible    :[/bold] [cyan]{cfg.target.base_url}[/cyan]\n"
        f"[bold]🔑 Scan ID  :[/bold] [yellow]{scan_id}[/yellow]\n"
        f"[bold]🔧 Modules  :[/bold] {', '.join(f'[cyan]{m}[/cyan]' for m in modules)}\n"
        f"[bold]⏱  Délai    :[/bold] {cfg.scan.delay_between_requests}s entre requêtes\n"
        f"[bold]🕐 Démarrage:[/bold] {datetime.datetime.now().strftime('%H:%M:%S')}",
        title="[bold cyan]BAC-Lab Scan[/bold cyan]",
        border_style="cyan",
        padding=(1, 2),
    ))


def _print_module_header(module_key: str, meta: dict) -> None:
    """Affiche l'en-tête d'un module."""
    console.print(f"\n[bold cyan]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]")
    console.print(
        f"[bold white]🔍 Module : {meta['name']}[/bold white]  "
        f"[dim]({meta['cwe']})[/dim]"
    )
    console.print(f"[dim]   {meta['description']}[/dim]")
    console.print(f"[bold cyan]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold cyan]\n")


def _print_module_results(result: ModuleResult, elapsed_ms: int) -> None:
    """Affiche les résultats d'un module."""
    duration_str = f"{elapsed_ms / 1000:.2f}s"

    if result.status == ScanStatus.FAILED:
        console.print(f"\n[red]❌ Module échoué ({duration_str}): {result.error_message}[/red]")
        return

    if not result.findings:
        console.print(f"\n[green]✅ Aucune vulnérabilité détectée ({duration_str})[/green]")
        return

    console.print(f"\n[yellow]⚠  {len(result.findings)} finding(s) détecté(s) en {duration_str}:[/yellow]\n")

    for finding in sorted(result.findings, key=lambda f: list(Severity).index(f.severity)):
        icon  = SEVERITY_ICONS.get(finding.severity, "⚪")
        color = SEVERITY_COLORS.get(finding.severity, "white")

        console.print(
            f"  {icon} [{color}][{finding.severity.value.upper():8}][/{color}] "
            f"[bold]{finding.title}[/bold]"
        )
        console.print(f"       [dim]Endpoint: {finding.endpoint}[/dim]")
        if finding.cwe_id:
            console.print(f"       [dim]CWE: {finding.cwe_id} | CVSS: {finding.cvss_score or 'N/A'}[/dim]")
        console.print()


def _print_scan_summary(result: ScanResult) -> None:
    """Affiche le résumé final du scan."""
    all_findings = result.all_findings

    # Compter par sévérité
    counts = {s: 0 for s in Severity}
    for f in all_findings:
        counts[f.severity] += 1

    # Score de risque
    risk_score = result.risk_score
    risk_color = "red" if risk_score >= 8 else "yellow" if risk_score >= 5 else "green"

    summary_text = (
        f"[bold]📊 Résumé du Scan[/bold]\n\n"
        f"  Scan ID      : [yellow]{result.scan_id}[/yellow]\n"
        f"  Cible        : [cyan]{result.target_url}[/cyan]\n"
        f"  Modules      : {len(result.modules_run)}\n"
        f"  Total findings: [bold]{len(all_findings)}[/bold]\n\n"
        f"  {SEVERITY_ICONS[Severity.CRITICAL]} [bold red]Critical[/bold red]  : {counts[Severity.CRITICAL]}\n"
        f"  {SEVERITY_ICONS[Severity.HIGH]}     [red]High[/red]      : {counts[Severity.HIGH]}\n"
        f"  {SEVERITY_ICONS[Severity.MEDIUM]}   [yellow]Medium[/yellow]    : {counts[Severity.MEDIUM]}\n"
        f"  {SEVERITY_ICONS[Severity.LOW]}   [blue]Low[/blue]       : {counts[Severity.LOW]}\n"
        f"  {SEVERITY_ICONS[Severity.INFO]}   [cyan]Info[/cyan]      : {counts[Severity.INFO]}\n\n"
        f"  Score de risque global : [{risk_color}]{risk_score}/10[/{risk_color}]"
    )

    console.print(f"\n\n[bold cyan]{'═' * 52}[/bold cyan]")
    console.print(Panel(summary_text, title="[bold green]✅ Scan Terminé[/bold green]", border_style="green"))

    # Afficher les top findings critiques
    critical = [f for f in all_findings if f.severity == Severity.CRITICAL]
    if critical:
        console.print("\n[bold red]🚨 Findings Critiques :[/bold red]")
        for i, finding in enumerate(critical, 1):
            console.print(f"  {i}. [bold]{finding.title}[/bold]")
            console.print(f"     [dim]→ {finding.endpoint} [{finding.module_name}][/dim]")


# ═══════════════════════════════════════════════════════════════════
# SAUVEGARDE DES RÉSULTATS
# ═══════════════════════════════════════════════════════════════════

def _save_results(
    result: ScanResult,
    output: Optional[str],
    fmt: str,
    cfg: EngineConfig,
) -> Optional[str]:
    """Sauvegarde les résultats dans les formats demandés."""

    results_dir = Path(cfg.output.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"scan_{result.scan_id}_{timestamp}"

    saved_path = None

    # JSON (toujours sauvegardé)
    if fmt in ("json", "all", "console") or output:
        json_path = Path(output) if output and fmt == "json" else results_dir / f"{base_name}.json"
        json_path.parent.mkdir(parents=True, exist_ok=True)
        with open(json_path, "w", encoding="utf-8") as f:
            f.write(result.to_json())
        saved_path = str(json_path)
        console.print(f"[dim]  JSON → {json_path}[/dim]")

    # HTML
    if fmt in ("html", "all"):
        html_path = results_dir / f"{base_name}.html"
        _generate_html_report(result.to_dict(), str(html_path))
        console.print(f"[dim]  HTML → {html_path}[/dim]")
        if not saved_path:
            saved_path = str(html_path)

    return saved_path


# ═══════════════════════════════════════════════════════════════════
# GÉNÉRATEUR DE RAPPORT HTML
# ═══════════════════════════════════════════════════════════════════

def _generate_html_report(data: dict, output_path: str) -> None:
    """Génère un rapport HTML professionnel."""
    findings_html = ""
    for module in data.get("modules", []):
        for finding in module.get("findings", []):
            sev = finding.get("severity", "info")
            color_map = {
                "critical": "#dc2626",
                "high":     "#ea580c",
                "medium":   "#ca8a04",
                "low":      "#2563eb",
                "info":     "#0891b2",
            }
            color = color_map.get(sev, "#6b7280")
            findings_html += f"""
            <div class="finding" style="border-left: 4px solid {color}; margin: 16px 0; padding: 16px; background: #1f2937; border-radius: 4px;">
              <div style="display:flex; justify-content:space-between; align-items:center;">
                <h3 style="color:#f3f4f6; margin:0; font-size:16px;">{finding.get('title','')}</h3>
                <span style="background:{color}; color:white; padding:2px 10px; border-radius:12px; font-size:12px; font-weight:bold;">{sev.upper()}</span>
              </div>
              <p style="color:#9ca3af; margin:8px 0 4px;"><strong style="color:#6b7280;">Module:</strong> {finding.get('module_name','')} | <strong style="color:#6b7280;">CWE:</strong> {finding.get('cwe_id','N/A')} | <strong style="color:#6b7280;">CVSS:</strong> {finding.get('cvss_score','N/A')}</p>
              <p style="color:#d1d5db; margin:8px 0;">{finding.get('description','')}</p>
              <p style="color:#9ca3af; margin:4px 0;"><strong style="color:#6b7280;">Endpoint:</strong> <code style="color:#60a5fa;">{finding.get('endpoint','')}</code></p>
              {'<details><summary style="color:#6b7280;cursor:pointer;">Preuve</summary><pre style="background:#111827;color:#86efac;padding:12px;border-radius:4px;overflow-x:auto;font-size:12px;">' + str(finding.get('evidence','')).replace('<','&lt;').replace('>','&gt;') + '</pre></details>' if finding.get('evidence') else ''}
              <p style="color:#4ade80; margin:8px 0;"><strong>Remédiation:</strong> {finding.get('remediation','')}</p>
            </div>"""

    summary = data.get("summary", {})
    by_sev = summary.get("by_severity", {})

    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BAC-Lab — Rapport de Scan {data.get('scan_id','')}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #111827; color: #f3f4f6; padding: 32px; }}
  h1 {{ color: #06b6d4; font-size: 28px; margin-bottom: 8px; }}
  h2 {{ color: #e5e7eb; font-size: 20px; margin: 32px 0 16px; border-bottom: 1px solid #374151; padding-bottom: 8px; }}
  .badge {{ display:inline-block; padding: 2px 10px; border-radius: 12px; font-size:12px; font-weight:bold; color:white; }}
  .critical {{ background:#dc2626; }} .high {{ background:#ea580c; }}
  .medium {{ background:#ca8a04; }} .low {{ background:#2563eb; }} .info {{ background:#0891b2; }}
  .stats {{ display:grid; grid-template-columns: repeat(5, 1fr); gap:16px; margin:24px 0; }}
  .stat-card {{ background:#1f2937; padding:20px; border-radius:8px; text-align:center; }}
  .stat-card .num {{ font-size:36px; font-weight:bold; }}
  .stat-card .label {{ color:#9ca3af; font-size:13px; margin-top:4px; }}
  .meta {{ background:#1f2937; padding:20px; border-radius:8px; margin:24px 0; }}
  .meta p {{ margin:8px 0; color:#d1d5db; }} .meta strong {{ color:#9ca3af; }}
  code {{ background:#374151; padding:2px 6px; border-radius:3px; font-family:monospace; }}
  pre {{ white-space: pre-wrap; word-break: break-all; }}
</style>
</head>
<body>
<h1>🛡️ BAC-Lab — Rapport de Sécurité</h1>
<p style="color:#9ca3af;">A01:2025 Broken Access Control — PFE Cybersécurité</p>

<div class="meta">
  <p><strong>Scan ID :</strong> {data.get('scan_id','')}</p>
  <p><strong>Cible :</strong> <code>{data.get('target_url','')}</code></p>
  <p><strong>Démarré :</strong> {data.get('started_at','')}</p>
  <p><strong>Terminé :</strong> {data.get('completed_at','')}</p>
  <p><strong>Score de risque :</strong> <span style="color:#dc2626;font-weight:bold;">{data.get('risk_score',0)}/10</span></p>
</div>

<h2>📊 Résumé</h2>
<div class="stats">
  <div class="stat-card"><div class="num" style="color:#dc2626;">{by_sev.get('critical',0)}</div><div class="label">Critical</div></div>
  <div class="stat-card"><div class="num" style="color:#ea580c;">{by_sev.get('high',0)}</div><div class="label">High</div></div>
  <div class="stat-card"><div class="num" style="color:#ca8a04;">{by_sev.get('medium',0)}</div><div class="label">Medium</div></div>
  <div class="stat-card"><div class="num" style="color:#2563eb;">{by_sev.get('low',0)}</div><div class="label">Low</div></div>
  <div class="stat-card"><div class="num" style="color:#0891b2;">{by_sev.get('info',0)}</div><div class="label">Info</div></div>
</div>

<h2>🔍 Findings Détaillés</h2>
{findings_html if findings_html else '<p style="color:#6b7280;">Aucun finding détecté.</p>'}

<footer style="margin-top:64px; text-align:center; color:#4b5563; font-size:13px;">
  Généré par Integrity-Lab Engine v1.0 — A08:2025 — Usage académique uniquement
</footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)


def _generate_txt_report(data: dict, output_path: str) -> None:
    """Génère un rapport texte simple."""
    lines = [
        "═" * 60,
        "BAC-LAB — RAPPORT DE SÉCURITÉ",
        "═" * 60,
        f"Scan ID  : {data.get('scan_id','')}",
        f"Cible    : {data.get('target_url','')}",
        f"Démarré  : {data.get('started_at','')}",
        f"Terminé  : {data.get('completed_at','')}",
        f"Score    : {data.get('risk_score',0)}/10",
        "",
    ]
    for module in data.get("modules", []):
        for finding in module.get("findings", []):
            lines += [
                "─" * 60,
                f"[{finding.get('severity','').upper()}] {finding.get('title','')}",
                f"Module    : {finding.get('module_name','')}",
                f"Endpoint  : {finding.get('endpoint','')}",
                f"CWE       : {finding.get('cwe_id','N/A')}",
                f"CVSS      : {finding.get('cvss_score','N/A')}",
                "",
                f"Description:",
                f"  {finding.get('description','')}",
                "",
                f"Remédiation:",
                f"  {finding.get('remediation','')}",
                "",
            ]

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


# ═══════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    cli(obj={})
