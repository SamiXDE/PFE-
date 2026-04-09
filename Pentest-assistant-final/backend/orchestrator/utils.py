"""
╔══════════════════════════════════════════════════════════════════╗
║   Orchestrator — Fonctions Utilitaires                           ║
║   Sauvegarde JSON/HTML, affichage Rich, bannière                 ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Optional

from orchestrator.models import OrchestratorReport, Severity


# ─────────────────────────────────────────────
# SAUVEGARDE
# ─────────────────────────────────────────────

def save_json_report(report: OrchestratorReport, output_dir: str) -> Path:
    """
    Sauvegarde le rapport en JSON.

    Args:
        report:     Rapport à sauvegarder
        output_dir: Dossier de destination

    Returns:
        Path du fichier sauvegardé
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"orchestrator_{report.scan_id}_{timestamp}.json"
    filepath = out / filename

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(report.to_json())

    return filepath


def generate_html_report(report: OrchestratorReport, output_dir: str) -> Path:
    """
    Génère un rapport HTML unifié professionnel.

    Args:
        report:     Rapport source
        output_dir: Dossier de destination

    Returns:
        Path du fichier HTML
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"orchestrator_{report.scan_id}_{timestamp}.html"
    filepath = out / filename

    data = report.to_dict()
    by_sev = data["summary"]["by_severity"]

    # ── Générer les cards de findings ─────────────────
    findings_html = ""
    for engine in data.get("engines", []):
        engine_name = engine.get("engine_name", "")
        owasp = engine.get("owasp_category", "")
        for finding in engine.get("findings", []):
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
            <div class="finding" style="border-left: 4px solid {color}; margin: 16px 0; padding: 16px; background: #1f2937; border-radius: 8px;">
              <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px;">
                <h3 style="color:#f3f4f6; margin:0; font-size:16px;">{finding.get('title','')}</h3>
                <div style="display:flex; gap:6px; align-items:center;">
                  <span style="background:{color}; color:white; padding:2px 10px; border-radius:12px; font-size:12px; font-weight:bold;">{sev.upper()}</span>
                  <span style="background:#1e3a5f; color:#60a5fa; padding:2px 10px; border-radius:12px; font-size:11px;">{owasp}</span>
                </div>
              </div>
              <p style="color:#9ca3af; margin:8px 0 4px; font-size:13px;">
                <strong style="color:#6b7280;">Engine:</strong> {engine_name}
                | <strong style="color:#6b7280;">Module:</strong> {finding.get('module_name','')}
                | <strong style="color:#6b7280;">CWE:</strong> {finding.get('cwe_id','N/A')}
                | <strong style="color:#6b7280;">CVSS:</strong> {finding.get('cvss_score','N/A')}
              </p>
              <p style="color:#d1d5db; margin:8px 0;">{finding.get('description','')}</p>
              <p style="color:#9ca3af; margin:4px 0;">
                <strong style="color:#6b7280;">Endpoint:</strong>
                <code style="color:#60a5fa; background:#111827; padding:2px 6px; border-radius:3px;">{finding.get('endpoint','')}</code>
              </p>
              {'<details><summary style="color:#6b7280;cursor:pointer;margin-top:8px;">🔍 Evidence</summary><pre style="background:#111827;color:#86efac;padding:12px;border-radius:4px;overflow-x:auto;font-size:12px;margin-top:4px;">' + str(finding.get('evidence','')).replace('<','&lt;').replace('>','&gt;') + '</pre></details>' if finding.get('evidence') else ''}
              {'<p style="color:#4ade80; margin:8px 0;"><strong>Remédiation:</strong> ' + finding.get('remediation','') + '</p>' if finding.get('remediation') else ''}
            </div>"""

    # ── Construire le HTML complet ────────────────────
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PFE Security Orchestrator — Rapport {data.get('scan_id','')}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #0d1117; color: #f3f4f6; padding: 32px; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ color: #06b6d4; font-size: 28px; margin-bottom: 8px; }}
  h2 {{ color: #e5e7eb; font-size: 20px; margin: 32px 0 16px; border-bottom: 1px solid #374151; padding-bottom: 8px; }}
  .header {{ background: linear-gradient(135deg, #0f172a, #1e293b); border: 1px solid #334155; border-radius: 12px; padding: 24px; margin-bottom: 24px; }}
  .stats {{ display:grid; grid-template-columns: repeat(5, 1fr); gap:16px; margin:24px 0; }}
  .stat-card {{ background:#1f2937; padding:20px; border-radius:12px; text-align:center; border:1px solid #374151; }}
  .stat-card .num {{ font-size:36px; font-weight:bold; }}
  .stat-card .label {{ color:#9ca3af; font-size:13px; margin-top:4px; }}
  .meta {{ background:#1f2937; padding:20px; border-radius:8px; margin:24px 0; }}
  .meta p {{ margin:8px 0; color:#d1d5db; }} .meta strong {{ color:#9ca3af; }}
  .engine-summary {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap:16px; margin:20px 0; }}
  .engine-card {{ background:#1f2937; border:1px solid #374151; border-radius:12px; padding:20px; }}
  .engine-card h3 {{ color:#06b6d4; margin-bottom:12px; }}
  .engine-card .badge {{ display:inline-block; padding:2px 8px; border-radius:8px; font-size:11px; font-weight:bold; margin-right:4px; }}
  code {{ background:#374151; padding:2px 6px; border-radius:3px; font-family:monospace; }}
  pre {{ white-space: pre-wrap; word-break: break-all; }}
</style>
</head>
<body>
<div class="container">
<div class="header">
  <h1>🛡️ PFE Security Orchestrator — Rapport Unifié</h1>
  <p style="color:#9ca3af;">OWASP Top 10 2025 — A01 + A08 + A09 — PFE Cybersécurité</p>
</div>

<div class="meta">
  <p><strong>Scan ID :</strong> {data.get('scan_id','')}</p>
  <p><strong>Cible :</strong> <code>{data.get('target_url','')}</code></p>
  <p><strong>Démarré :</strong> {data.get('started_at','')[:19]}</p>
  <p><strong>Terminé :</strong> {data.get('completed_at','')[:19] if data.get('completed_at') else 'N/A'}</p>
  <p><strong>Moteurs :</strong> {data['summary']['total_engines']} moteurs | {data['summary']['total_modules']} modules</p>
  <p><strong>Score de risque :</strong> <span style="color:{'#dc2626' if data.get('risk_score',0)>=8 else '#ca8a04' if data.get('risk_score',0)>=5 else '#22c55e'};font-weight:bold;">{data.get('risk_score',0)}/10</span></p>
</div>

<h2>📊 Résumé par Sévérité</h2>
<div class="stats">
  <div class="stat-card"><div class="num" style="color:#dc2626;">{by_sev.get('critical',0)}</div><div class="label">🔴 Critical</div></div>
  <div class="stat-card"><div class="num" style="color:#ea580c;">{by_sev.get('high',0)}</div><div class="label">🟠 High</div></div>
  <div class="stat-card"><div class="num" style="color:#ca8a04;">{by_sev.get('medium',0)}</div><div class="label">🟡 Medium</div></div>
  <div class="stat-card"><div class="num" style="color:#2563eb;">{by_sev.get('low',0)}</div><div class="label">🔵 Low</div></div>
  <div class="stat-card"><div class="num" style="color:#0891b2;">{by_sev.get('info',0)}</div><div class="label">⚪ Info</div></div>
</div>

<h2>🔧 Résumé par Moteur</h2>
<div class="engine-summary">
"""
    for engine in data.get("engines", []):
        e_sev = engine.get("by_severity", {})
        status_color = "#22c55e" if engine.get("status") == "completed" else "#dc2626"
        html += f"""
  <div class="engine-card">
    <h3>{engine.get('engine_name','').replace('_',' ').title()}</h3>
    <p style="color:#9ca3af;font-size:13px;">{engine.get('owasp_category','')}</p>
    <p style="margin:8px 0;"><span style="color:{status_color};font-weight:bold;">● {engine.get('status','').upper()}</span></p>
    <p>{engine.get('total_findings',0)} findings | {len(engine.get('modules_run',[]))} modules | {engine.get('duration_ms',0)}ms</p>
    <div style="margin-top:8px;">
      <span class="badge" style="background:#3d0a0a;color:#f85149;">🔴 {e_sev.get('critical',0)}</span>
      <span class="badge" style="background:#3d1f0a;color:#f0883e;">🟠 {e_sev.get('high',0)}</span>
      <span class="badge" style="background:#3d2e0a;color:#e3b341;">🟡 {e_sev.get('medium',0)}</span>
      <span class="badge" style="background:#0a1f3d;color:#58a6ff;">🔵 {e_sev.get('low',0)}</span>
    </div>
    {'<p style="color:#f87171;margin-top:8px;font-size:12px;">Erreurs: ' + ", ".join(engine.get("errors",[])) + '</p>' if engine.get("errors") else ''}
  </div>"""

    html += f"""
</div>

<h2>🔍 Findings Détaillés ({data['summary']['total_findings']})</h2>
{findings_html if findings_html else '<p style="color:#6b7280;">Aucun finding détecté.</p>'}

<footer style="margin-top:64px; text-align:center; color:#4b5563; font-size:13px; border-top:1px solid #374151; padding-top:16px;">
  Généré par PFE Security Orchestrator v1.0 — OWASP Top 10 2025 — Usage académique uniquement
</footer>
</div>
</body>
</html>"""

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)

    return filepath


# ─────────────────────────────────────────────
# AFFICHAGE RICH
# ─────────────────────────────────────────────

BANNER = """
[bold cyan]
 ██████╗ ██████╗  ██████╗██╗  ██╗███████╗███████╗████████╗██████╗  █████╗ ████████╗ ██████╗ ██████╗
██╔═══██╗██╔══██╗██╔════╝██║  ██║██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
██║   ██║██████╔╝██║     ███████║█████╗  ███████╗   ██║   ██████╔╝███████║   ██║   ██║   ██║██████╔╝
██║   ██║██╔══██╗██║     ██╔══██║██╔══╝  ╚════██║   ██║   ██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
╚██████╔╝██║  ██║╚██████╗██║  ██║███████╗███████║   ██║   ██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
 ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
[/bold cyan]
[dim]   PFE Cybersécurité — Security Scan Orchestrator v1.0[/dim]
[dim]   OWASP Top 10 2025 — A01 + A08 + A09[/dim]
"""

SEVERITY_ICONS = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🔵",
    "info":     "⚪",
}


def print_banner(console) -> None:
    """Affiche la bannière de l'orchestrateur."""
    from rich.panel import Panel
    console.print(Panel(BANNER, border_style="cyan", padding=(0, 2)))


def print_engines_table(console, engines_info: dict) -> None:
    """Affiche la table des moteurs et modules disponibles."""
    from rich.table import Table
    from rich import box

    table = Table(
        title="🔧 Moteurs & Modules de Sécurité Disponibles",
        box=box.ROUNDED,
        border_style="cyan",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Moteur",      style="bold white", width=18)
    table.add_column("OWASP",       style="yellow",     width=12)
    table.add_column("Module ID",   style="cyan",       width=16)
    table.add_column("Nom",         style="bold",       width=26)
    table.add_column("Description",                     width=50)
    table.add_column("CWE",         style="dim",        width=18)

    for engine_name, info in engines_info.items():
        first_row = True
        for mod_id, meta in info["modules"].items():
            table.add_row(
                info["display_name"] if first_row else "",
                info["owasp_category"] if first_row else "",
                mod_id,
                meta["name"],
                meta["description"],
                meta.get("cwe", "—"),
            )
            first_row = False
        table.add_section()

    console.print()
    console.print(table)
    console.print()


def print_report_summary(console, report: OrchestratorReport) -> None:
    """Affiche le résumé du rapport dans la console Rich."""
    from rich.panel import Panel
    from rich.table import Table
    from rich import box

    by_sev = report.findings_by_severity
    risk = report.risk_score
    risk_color = "red" if risk >= 8 else "yellow" if risk >= 5 else "green"

    summary_text = (
        f"[bold]📊 Résumé du Scan Orchestrateur[/bold]\n\n"
        f"  Scan ID      : [yellow]{report.scan_id}[/yellow]\n"
        f"  Cible        : [cyan]{report.target_url}[/cyan]\n"
        f"  Moteurs      : {report.total_engines}\n"
        f"  Modules      : {report.total_modules}\n"
        f"  Total findings: [bold]{report.total_findings}[/bold]\n\n"
        f"  {SEVERITY_ICONS['critical']} [bold red]Critical[/bold red]  : {by_sev.get('critical', 0)}\n"
        f"  {SEVERITY_ICONS['high']}     [red]High[/red]      : {by_sev.get('high', 0)}\n"
        f"  {SEVERITY_ICONS['medium']}   [yellow]Medium[/yellow]    : {by_sev.get('medium', 0)}\n"
        f"  {SEVERITY_ICONS['low']}   [blue]Low[/blue]       : {by_sev.get('low', 0)}\n"
        f"  {SEVERITY_ICONS['info']}   [cyan]Info[/cyan]      : {by_sev.get('info', 0)}\n\n"
        f"  Score de risque : [{risk_color}]{risk}/10[/{risk_color}]"
    )

    console.print(f"\n\n[bold cyan]{'═' * 60}[/bold cyan]")
    console.print(Panel(
        summary_text,
        title="[bold green]✅ Scan Orchestrateur Terminé[/bold green]",
        border_style="green",
    ))

    # Résumé par moteur
    for er in report.engine_results:
        status_emoji = "✅" if er.status.value == "completed" else "❌"
        console.print(
            f"  {status_emoji} [bold]{er.engine_name}[/bold] "
            f"[dim]({er.owasp_category})[/dim] — "
            f"{er.total_findings} findings, "
            f"{len(er.modules_run)} modules, "
            f"{er.duration_ms}ms"
        )
        if er.errors:
            for err in er.errors:
                console.print(f"     [red]⚠ {err}[/red]")
