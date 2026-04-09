#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     PFE SECURITY ORCHESTRATOR — Point d'Entrée Principal         ║
║     Coordonne : A01 (BAC) + A02 (Misconf) + A08 (Integrity) + A09 (Logging) ║
║     Usage: python run_all.py [COMMAND] [OPTIONS]                 ║
╚══════════════════════════════════════════════════════════════════╝

Commandes disponibles :
  scan     — Lancer un scan orchestré (tous moteurs ou sélection)
  list     — Lister tous les moteurs et modules disponibles
  report   — Générer un rapport depuis un fichier JSON existant

Exemples :
  python run_all.py scan --target http://localhost:3000 --all
  python run_all.py scan --target http://localhost:3000 --engines broken_access integrity
  python run_all.py scan --target http://localhost:3000 --engines integrity --modules deserial cookie
  python run_all.py list
  python run_all.py report --input orchestrator_results/orchestrator_xxx.json
"""

from __future__ import annotations

import json
import sys
import os
from pathlib import Path
from typing import Optional

# Assurer que le dossier racine est dans le path
sys.path.insert(0, str(Path(__file__).parent))

import click
from rich.console import Console

from orchestrator import ScanOrchestrator, load_orchestrator_config
from orchestrator.utils import (
    print_banner,
    print_engines_table,
    print_report_summary,
    save_json_report,
    generate_html_report,
)

console = Console()


# ═══════════════════════════════════════════════════════════════════
# CLI GROUP
# ═══════════════════════════════════════════════════════════════════

@click.group()
@click.version_option(version="1.0.0", prog_name="PFE Security Orchestrator")
@click.option(
    "--config", "-c",
    default=None,
    help="Chemin vers orchestrator_config.yaml",
)
@click.option(
    "--log-level", "-l",
    default="INFO",
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
    help="Niveau de log",
    show_default=True,
)
@click.pass_context
def cli(ctx: click.Context, config: Optional[str], log_level: str):
    """
    PFE Security Orchestrator — Unified Security Scanner

    \b
    Coordonne 4 moteurs de scan :
      • A01:2025 — Broken Access Control (IDOR, CORS, JWT, CSRF, ...)
      • A02:2025 — Security Misconfiguration (Cookies, Headers, Fuzzing, ...)
      • A08:2025 — Software & Data Integrity (Deserialization, Supply Chain, ...)
      • A09:2025 — Security Logging & Alerting (Log Injection, Exposure, ...)
    """
    ctx.ensure_object(dict)

    cfg = load_orchestrator_config(config)
    cfg.log_level = log_level

    ctx.obj["config"] = cfg
    ctx.obj["orchestrator"] = ScanOrchestrator(config=cfg)


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : list
# ═══════════════════════════════════════════════════════════════════

@cli.command("list")
@click.pass_context
def list_cmd(ctx: click.Context):
    """Affiche tous les moteurs et modules disponibles."""
    print_banner(console)

    orch: ScanOrchestrator = ctx.obj["orchestrator"]
    engines_info = orch.list_all_engines()

    print_engines_table(console, engines_info)

    total = orch.total_modules
    console.print(f"[bold cyan]Total : {len(engines_info)} moteurs, {total} modules[/bold cyan]")
    console.print()
    console.print("[dim]Usage : python run_all.py scan --target URL --all[/dim]")
    console.print("[dim]        python run_all.py scan --target URL --engines integrity --modules deserial[/dim]")


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : scan
# ═══════════════════════════════════════════════════════════════════

@cli.command("scan")
@click.option(
    "--target", "-t",
    default=None,
    help="URL de la cible (override config)",
)
@click.option(
    "--engines", "-e",
    multiple=True,
    type=click.Choice(["broken_access", "integrity", "logging", "misconfiguration"], case_sensitive=False),
    help="Moteurs à exécuter (peut être répété)",
)
@click.option(
    "--modules", "-m",
    multiple=True,
    help="Modules spécifiques à exécuter (dans le contexte des moteurs sélectionnés)",
)
@click.option(
    "--all", "run_all",
    is_flag=True,
    default=False,
    help="Exécuter TOUS les moteurs avec TOUS les modules",
)
@click.option(
    "--output", "-o",
    default=None,
    help="Dossier de sortie pour les rapports",
)
@click.option(
    "--no-html",
    is_flag=True,
    default=False,
    help="Désactiver la génération du rapport HTML",
)
@click.option(
    "--no-banner",
    is_flag=True,
    default=False,
    help="Masquer le banner",
)
@click.pass_context
def run_scan(
    ctx: click.Context,
    target: Optional[str],
    engines: tuple,
    modules: tuple,
    run_all: bool,
    output: Optional[str],
    no_html: bool,
    no_banner: bool,
):
    """
    Lance un scan de sécurité orchestré.

    \b
    Exemples :
      python run_all.py scan --target http://localhost:3000 --all
      python run_all.py scan --target http://localhost:3000 --engines broken_access misconfiguration
      python run_all.py scan -t http://target:3000 -e misconfiguration -m cookies_analyzer_v3
    """
    if not no_banner:
        print_banner(console)

    orch: ScanOrchestrator = ctx.obj["orchestrator"]
    cfg = ctx.obj["config"]

    target_url = target or cfg.target_url
    output_dir = output or cfg.output_dir

    # ── Validation ────────────────────────────────────
    if not engines and not run_all:
        console.print("[red]❌ Spécifie --all ou --engines (broken_access, integrity, logging)[/red]")
        console.print("[dim]   python run_all.py list  — pour voir les modules disponibles[/dim]")
        sys.exit(1)

    # ── Scan ──────────────────────────────────────────
    console.print(f"\n[bold cyan]🎯 Cible : {target_url}[/bold cyan]")

    if run_all:
        console.print("[bold green]🚀 Lancement de TOUS les moteurs...[/bold green]\n")
        report = orch.run_all_scans(target_url)
    else:
        selected_engines = list(engines)
        console.print(f"[bold green]🚀 Moteurs sélectionnés : {', '.join(selected_engines)}[/bold green]")

        if modules:
            # Appliquer les mêmes modules à tous les moteurs sélectionnés
            modules_dict = {e: list(modules) for e in selected_engines}
            console.print(f"[bold green]📦 Modules : {', '.join(modules)}[/bold green]\n")
            report = orch.run_engines(selected_engines, target_url, modules_dict)
        else:
            console.print("[bold green]📦 Modules : TOUS[/bold green]\n")
            report = orch.run_engines(selected_engines, target_url)

    # ── Affichage du résumé ───────────────────────────
    print_report_summary(console, report)

    # ── Sauvegarde JSON ───────────────────────────────
    json_path = save_json_report(report, output_dir)
    console.print(f"\n[green]💾 Rapport JSON : {json_path}[/green]")

    # ── Rapport HTML ──────────────────────────────────
    if not no_html:
        html_path = generate_html_report(report, output_dir)
        console.print(f"[green]📄 Rapport HTML : {html_path}[/green]")

    # ── Code de sortie ────────────────────────────────
    critical = report.findings_by_severity.get("critical", 0)
    if critical > 0:
        console.print(f"\n[bold red]🚨 {critical} finding(s) CRITIQUE(S) détecté(s) ![/bold red]")
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════════
# COMMANDE : report
# ═══════════════════════════════════════════════════════════════════

@cli.command("report")
@click.option("--input", "-i", "input_file", required=True, help="Fichier JSON de résultats")
@click.option("--output", "-o", default=None, help="Dossier de sortie")
@click.pass_context
def generate_report(ctx: click.Context, input_file: str, output: Optional[str]):
    """Génère un rapport HTML depuis un fichier JSON existant."""
    print_banner(console)

    try:
        with open(input_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        from orchestrator.models import OrchestratorReport, EngineResult, UnifiedFinding, Severity, ScanStatus

        # Reconstruire le rapport depuis le JSON
        engine_results = []
        for eng_data in data.get("engines", []):
            findings = []
            for f_data in eng_data.get("findings", []):
                findings.append(UnifiedFinding(
                    module_name=f_data.get("module_name", ""),
                    engine_name=f_data.get("engine_name", ""),
                    severity=Severity(f_data.get("severity", "info")),
                    title=f_data.get("title", ""),
                    description=f_data.get("description", ""),
                    endpoint=f_data.get("endpoint", ""),
                    method=f_data.get("method", "GET"),
                    evidence=f_data.get("evidence"),
                    remediation=f_data.get("remediation"),
                    cwe_id=f_data.get("cwe_id"),
                    cvss_score=f_data.get("cvss_score"),
                    owasp_category=f_data.get("owasp_category"),
                ))
            engine_results.append(EngineResult(
                engine_name=eng_data.get("engine_name", ""),
                owasp_category=eng_data.get("owasp_category", ""),
                status=ScanStatus(eng_data.get("status", "completed")),
                findings=findings,
                modules_run=eng_data.get("modules_run", []),
                duration_ms=eng_data.get("duration_ms", 0),
                errors=eng_data.get("errors", []),
            ))

        report = OrchestratorReport(
            scan_id=data.get("scan_id", ""),
            target_url=data.get("target_url", ""),
            engine_results=engine_results,
            started_at=data.get("started_at", ""),
            completed_at=data.get("completed_at"),
            status=ScanStatus(data.get("status", "completed")),
        )

        output_dir = output or ctx.obj["config"].output_dir
        html_path = generate_html_report(report, output_dir)
        console.print(f"[green]✅ Rapport HTML généré : {html_path}[/green]")

    except Exception as e:
        console.print(f"[red]❌ Erreur : {e}[/red]")
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    cli(obj={})
