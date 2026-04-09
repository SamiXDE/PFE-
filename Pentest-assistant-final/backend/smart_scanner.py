#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     Smart Security Scanner — Interface CLI Améliorée            ║
║     3 phases: Discover -> Validate -> Targeted Scan              ║
║     Rapports JSON/HTML dans orchestrator_results                  ║
╚══════════════════════════════════════════════════════════════════╝

Ethics/Safety:
- Respects robots.txt by default during discovery (override with --ignore-robots)
- Uses timeouts and rate limiting to avoid hammering targets
"""

from __future__ import annotations

import argparse
import json
import re
import time
import urllib.parse
import urllib.robotparser
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
import uuid

import requests
from rich.console import Console
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeRemainingColumn
from rich.live import Live
from rich.layout import Layout
from rich.align import Align


ALLOWED_STATUS_CODES = {200, 301, 302, 401, 403, 405, 503}
EXCLUDED_STATUS_CODES = {404, 410}

COMMON_API_PREFIXES = ["", "/api", "/v1", "/v2", "/graphql", "/wp-json", "/api/v1"]
COMMON_DESCRIPTOR_PATHS = ["/api.json", "/swagger.json", "/openapi.json"]

DEFAULT_UA = "SmartScanner/1.0 (+https://github.com/tonrepo)"

# Console Rich pour l'interface améliorée
console = Console()

# Bannière Smart Scanner
BANNER = """
[bold cyan]
 ██████╗ ██████╗  ██████╗██╗  ██╗███████╗███████╗████████╗██████╗  █████╗ ████████╗ ██████╗ ██████╗
██╔═══██╗██╔══██╗██╔════╝██║  ██║██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
██║   ██║██████╔╝██║     ███████║█████╗  ███████╗   ██║   ██████╔╝███████║   ██║   ██║   ██║██████╔╝
██║   ██║██╔══██╗██║     ██╔══██║██╔══╝  ╚════██║   ██║   ██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
╚██████╔╝██║  ██║╚██████╗██║  ██║███████╗███████║   ██║   ██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
 ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
[/bold cyan]
[dim]           Smart Security Scanner — 3 Phases: Discover → Validate → Scan[/dim]
[dim]           Rapports intelligents avec détection de vulnérabilités ciblées[/dim]
"""

# Icônes de sévérité
SEVERITY_ICONS = {
    "critical": "🔴",
    "high":     "🟠", 
    "medium":   "🟡",
    "low":      "🔵",
    "info":     "⚪",
}


def print_banner() -> None:
    """Affiche la bannière du Smart Scanner."""
    console.print(Panel(BANNER, border_style="cyan", padding=(0, 2)))


def display_scan_config():
    """Affiche la configuration de scan disponible."""
    table = Table(title="🔧 Options de Scan Smart Scanner", show_header=True, header_style="bold cyan")
    table.add_column("Phase", style="green", width=12)
    table.add_column("Action", style="white", width=25)
    table.add_column("Description", style="dim", width=50)
    
    configs = [
        ("Découverte", "Crawler HTML", "Explore les pages HTML pour trouver des liens"),
        ("Découverte", "Sitemap.xml", "Analyse le sitemap pour extraire les URLs"),
        ("Découverte", "OpenAPI/Swagger", "Détecte les endpoints API via les descriptors"),
        ("Découverte", "JavaScript parsing", "Extrait les URLs des fichiers JS"),
        ("Validation", "HEAD/GET requests", "Vérifie la validité des endpoints"),
        ("Scan", "Security headers", "Teste les en-têtes de sécurité manquants"),
        ("Scan", "Rate limiting", "Vérifie la limitation de débit sur les POST"),
        ("Scan", "SSTI detection", "Détecte les injections de templates côté serveur"),
        ("Scan", "Auth brute-force", "Teste la protection contre les attaques brute-force"),
    ]
    
    for phase, action, desc in configs:
        table.add_row(phase, action, desc)
    
    console.print(table)
    console.print()


def get_target_url():
    """Demande l'URL de la cible avec validation."""
    console.print(Panel.fit(
        "🌐 Veuillez entrer l'URL de la cible à scanner\n"
        "Le scanner effectuera 3 phases : Découverte → Validation → Scan",
        title="Configuration du Smart Scan"
    ))
    
    while True:
        target = Prompt.ask("📍 URL de la cible", default="https://project-sahara-traveling.vercel.app")
        
        if target.startswith(("http://", "https://")):
            return target
        else:
            console.print("[red]❌ L'URL doit commencer par http:// ou https://[/red]")


def configure_scan_options():
    """Configure les options avancées du scan."""
    console.print("\n[bold cyan]⚙️  Configuration avancée du scan[/bold cyan]")
    
    options = {
        "ignore_robots": Confirm.ask("🤖 Ignorer robots.txt ?", default=False),
        "verbose": Confirm.ask("📝 Mode verbeux ?", default=True),
        "timeout_discovery": IntPrompt.ask("⏱️  Timeout découverte (secondes)", default=5),
        "timeout_scan": IntPrompt.ask("⏱️  Timeout scan (secondes)", default=15),
        "max_pages": IntPrompt.ask("📄 Max pages à crawler", default=30),
        "max_js_files": IntPrompt.ask("📜 Max fichiers JS à analyser", default=12),
    }
    
    # Options avancées (optionnelles)
    console.print("\n[dim]Options avancées (laisser vide pour ignorer)[/dim]")
    
    auth_token = Prompt.ask("🔑 Token Bearer (optionnel)", default="")
    if auth_token:
        options["auth_token"] = auth_token
    
    cookie = Prompt.ask("🍪 Cookie brut (optionnel)", default="")
    if cookie:
        options["cookie"] = cookie
        
    proxy = Prompt.ask("🌐 Proxy HTTP (optionnel)", default="")
    if proxy:
        options["proxy"] = proxy
        
    api_prefix = Prompt.ask("🔧 Forcer préfixe API (optionnel)", default="")
    if api_prefix:
        options["force_api_prefix"] = api_prefix
    
    return options


def confirm_scan(target: str, options: dict) -> bool:
    """Demande confirmation avant de lancer le scan."""
    console.print("\n" + "="*60)
    console.print(f"[bold cyan]🎯 Cible :[/bold cyan] {target}")
    
    console.print(f"[bold green]⚙️  Configuration :[/bold green]")
    console.print(f"   • Robots.txt : {'Ignoré' if options['ignore_robots'] else 'Respecté'}")
    console.print(f"   • Mode verbeux : {'Activé' if options['verbose'] else 'Désactivé'}")
    console.print(f"   • Timeout découverte : {options['timeout_discovery']}s")
    console.print(f"   • Timeout scan : {options['timeout_scan']}s")
    console.print(f"   • Max pages : {options['max_pages']}")
    console.print(f"   • Max fichiers JS : {options['max_js_files']}")
    
    if options.get('auth_token'):
        console.print(f"   • Auth token : ✔️")
    if options.get('cookie'):
        console.print(f"   • Cookie : ✔️")
    if options.get('proxy'):
        console.print(f"   • Proxy : {options['proxy']}")
    if options.get('force_api_prefix'):
        console.print(f"   • Préfixe API : {options['force_api_prefix']}")
    
    console.print("="*60 + "\n")
    
    return Confirm.ask("🔥 Lancer le Smart Scan maintenant ?", default=True)


def save_smart_report(report: Dict[str, Any], output_dir: str = "orchestrator_results") -> Tuple[Path, Path]:
    """
    Sauvegarde le rapport du Smart Scanner en JSON et HTML.
    
    Args:
        report: Rapport généré par le Smart Scanner
        output_dir: Dossier de destination (par défaut: orchestrator_results)
        
    Returns:
        Tuple (Path JSON, Path HTML)
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    
    # Générer un ID unique pour le scan
    scan_id = f"smart_{uuid.uuid4().hex[:8]}"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    # Sauvegarde JSON
    json_filename = f"{scan_id}_{timestamp}.json"
    json_path = out / json_filename
    
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    
    # Génération HTML
    html_filename = f"{scan_id}_{timestamp}.html"
    html_path = out / html_filename
    
    # Extraire les données du rapport
    target = report.get("target", {})
    recon = report.get("recon", {})
    scan = report.get("scan", {})
    findings = scan.get("findings", [])
    summary = scan.get("summary", {})
    metadata = report.get("metadata", {})
    
    # Générer le HTML
    html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Smart Security Scanner — Rapport {scan_id}</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; background: #0d1117; color: #f3f4f6; padding: 32px; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ color: #06b6d4; font-size: 28px; margin-bottom: 8px; }}
  h2 {{ color: #e5e7eb; font-size: 20px; margin: 32px 0 16px; border-bottom: 1px solid #374151; padding-bottom: 8px; }}
  .header {{ background: linear-gradient(135deg, #0f172a, #1e293b); border: 1px solid #334155; border-radius: 12px; padding: 24px; margin-bottom: 24px; }}
  .stats {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap:16px; margin:24px 0; }}
  .stat-card {{ background:#1f2937; padding:20px; border-radius:12px; text-align:center; border:1px solid #374151; }}
  .stat-card .num {{ font-size:36px; font-weight:bold; }}
  .stat-card .label {{ color:#9ca3af; font-size:13px; margin-top:4px; }}
  .meta {{ background:#1f2937; padding:20px; border-radius:8px; margin:24px 0; }}
  .meta p {{ margin:8px 0; color:#d1d5db; }} .meta strong {{ color:#9ca3af; }}
  .phase {{ background:#1e293b; border:1px solid #374151; border-radius:12px; padding:20px; margin:20px 0; }}
  .phase h3 {{ color:#10b981; margin-bottom:12px; }}
  .finding {{ border-left: 4px solid #6b7280; margin: 16px 0; padding: 16px; background: #1f2937; border-radius: 8px; }}
  .finding.critical {{ border-left-color: #dc2626; }}
  .finding.high {{ border-left-color: #ea580c; }}
  .finding.medium {{ border-left-color: #ca8a04; }}
  .finding.low {{ border-left-color: #2563eb; }}
  .finding.info {{ border-left-color: #0891b2; }}
  .severity {{ display:inline-block; padding:2px 8px; border-radius:12px; font-size:11px; font-weight:bold; margin-right:8px; }}
  .severity.critical {{ background:#dc2626; color:white; }}
  .severity.high {{ background:#ea580c; color:white; }}
  .severity.medium {{ background:#ca8a04; color:white; }}
  .severity.low {{ background:#2563eb; color:white; }}
  .severity.info {{ background:#0891b2; color:white; }}
  code {{ background:#374151; padding:2px 6px; border-radius:3px; font-family:monospace; }}
  pre {{ white-space: pre-wrap; word-break: break-all; }}
</style>
</head>
<body>
<div class="container">
<div class="header">
  <h1>🛡️ Smart Security Scanner — Rapport</h1>
  <p style="color:#9ca3af;">Scan intelligent en 3 phases : Découverte → Validation → Scan ciblé</p>
</div>

<div class="meta">
  <p><strong>Scan ID :</strong> {scan_id}</p>
  <p><strong>Cible :</strong> <code>{target.get('url', 'N/A')}</code></p>
  <p><strong>Démarré :</strong> {metadata.get('started_at', '')[:19]}</p>
  <p><strong>Terminé :</strong> {metadata.get('completed_at', '')[:19] if metadata.get('completed_at') else 'N/A'}</p>
  <p><strong>Version Scanner :</strong> {metadata.get('scanner_version', 'N/A')}</p>
  <p><strong>Total requêtes :</strong> {metadata.get('total_requests', 0)}</p>
</div>

<h2>📊 Statistiques du Scan</h2>
<div class="stats">
  <div class="stat-card"><div class="num" style="color:#10b981;">{recon.get('urls_discovered', 0)}</div><div class="label">URLs découvertes</div></div>
  <div class="stat-card"><div class="num" style="color:#3b82f6;">{recon.get('urls_validated', 0)}</div><div class="label">URLs validées</div></div>
  <div class="stat-card"><div class="num" style="color:#f59e0b;">{scan.get('endpoints_tested', 0)}</div><div class="label">Endpoints testés</div></div>
  <div class="stat-card"><div class="num" style="color:#ef4444;">{summary.get('total_findings', 0)}</div><div class="label">Findings</div></div>
  <div class="stat-card"><div class="num" style="color:#8b5cf6;">{summary.get('risk_score', 0)}/10</div><div class="label">Score risque</div></div>
</div>

<h2>🔍 Phase 1 : Découverte</h2>
<div class="phase">
  <h3>Sources de découverte</h3>
  <p>URLs découvertes : {recon.get('urls_discovered', 0)}</p>
  <p>URLs validées : {recon.get('urls_validated', 0)}</p>
  <p>URLs exclues : {recon.get('urls_excluded', 0)}</p>
  <p>Durée : {recon.get('duration_seconds', 0)}s</p>
  
  <h4>Sources :</h4>
  <ul style="color:#9ca3af; margin-left:20px;">
    <li>Crawler : {recon.get('sources', {}).get('crawler', 0)} URLs</li>
    <li>Sitemap : {recon.get('sources', {}).get('sitemap', 0)} URLs</li>
    <li>OpenAPI : {recon.get('sources', {}).get('openapi', 0)} URLs</li>
    <li>JS Parser : {recon.get('sources', {}).get('js_parser', 0)} URLs</li>
  </ul>
</div>

<h2>✅ Phase 2 : Validation</h2>
<div class="phase">
  <p>Endpoints validés avec méthodes HTTP : {scan.get('endpoints_tested', 0)}</p>
  <p>Durée : {scan.get('duration_seconds', 0)}s</p>
</div>

<h2>🚨 Phase 3 : Scan de Sécurité</h2>
<div class="phase">
  <p>Endpoints scannés : {scan.get('endpoints_tested', 0)}</p>
  <p>Findings détectés : {summary.get('total_findings', 0)}</p>
  <p>Score de risque : {summary.get('risk_score', 0)}/10</p>
</div>

<h2>🔍 Findings Détaillés ({len(findings)})</h2>
"""
    
    # Ajouter les findings
    for finding in findings:
        severity = finding.get('severity', 'info')
        html += f"""
<div class="finding {severity}">
  <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
    <h3 style="color:#f3f4f6; margin:0;">{finding.get('title', 'Sans titre')}</h3>
    <span class="severity {severity}">{severity.upper()}</span>
  </div>
  <p style="color:#9ca3af; margin:8px 0;">
    <strong>ID:</strong> {finding.get('id', 'N/A')} | 
    <strong>CWE:</strong> {finding.get('cwe_id', 'N/A')} | 
    <strong>CVSS:</strong> {finding.get('cvss_score', 'N/A')}
  </p>
  <p style="color:#d1d5db; margin:8px 0;">{finding.get('evidence', 'Pas de preuve')}</p>
  <p style="color:#4ade80; margin:8px 0;"><strong>Remédiation:</strong> {finding.get('remediation', 'Non spécifiée')}</p>
  <p style="color:#9ca3af; margin:4px 0;">
    <strong>Endpoint:</strong> <code>{finding.get('endpoint', 'N/A')}</code> | 
    <strong>Méthode:</strong> {finding.get('method', 'N/A')}
  </p>
</div>"""
    
    html += """
<footer style="margin-top:64px; text-align:center; color:#4b5563; font-size:13px; border-top:1px solid #374151; padding-top:16px;">
  Généré par Smart Security Scanner v1.0 — PFE Cybersécurité — Usage académique uniquement
</footer>
</div>
</body>
</html>"""
    
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html)
    
    return json_path, html_path


def print_smart_summary(console: Console, report: Dict[str, Any]) -> None:
    """Affiche le résumé du rapport Smart Scanner."""
    target = report.get("target", {})
    recon = report.get("recon", {})
    scan = report.get("scan", {})
    summary = scan.get("summary", {})
    metadata = report.get("metadata", {})
    
    by_sev = summary.get("by_severity", {})
    risk = summary.get("risk_score", 0)
    risk_color = "red" if risk >= 8 else "yellow" if risk >= 5 else "green"
    
    summary_text = (
        f"[bold]📊 Résumé du Smart Scan[/bold]\n\n"
        f"  Cible           : [cyan]{target.get('url', 'N/A')}[/cyan]\n"
        f"  URLs découvertes: [yellow]{recon.get('urls_discovered', 0)}[/yellow]\n"
        f"  URLs validées   : [yellow]{recon.get('urls_validated', 0)}[/yellow]\n"
        f"  Endpoints testés: [bold]{scan.get('endpoints_tested', 0)}[/bold]\n"
        f"  Total findings  : [bold]{summary.get('total_findings', 0)}[/bold]\n"
        f"  Requêtes totales: {metadata.get('total_requests', 0)}\n\n"
        f"  {SEVERITY_ICONS['critical']} [bold red]Critical[/bold red]  : {by_sev.get('critical', 0)}\n"
        f"  {SEVERITY_ICONS['high']}     [red]High[/red]      : {by_sev.get('high', 0)}\n"
        f"  {SEVERITY_ICONS['medium']}   [yellow]Medium[/yellow]    : {by_sev.get('medium', 0)}\n"
        f"  {SEVERITY_ICONS['low']}   [blue]Low[/blue]       : {by_sev.get('low', 0)}\n\n"
        f"  Score de risque   : [{risk_color}]{risk}/10[/{risk_color}]"
    )
    
    console.print(f"\n\n[bold cyan]{'═' * 60}[/bold cyan]")
    console.print(Panel(
        summary_text,
        title="[bold green]✅ Smart Scan Terminé[/bold green]",
        border_style="green",
    ))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def sleep_s(rate_s: float) -> None:
    if rate_s and rate_s > 0:
        time.sleep(rate_s)


def normalize_url(url: str) -> str:
    """Normalise : lowercase, remove trailing slash, sort query params"""
    p = urllib.parse.urlparse(url)
    scheme = (p.scheme or "http").lower()
    netloc = p.netloc.lower()
    path = p.path or "/"
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    q = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    q.sort()
    query = urllib.parse.urlencode(q, doseq=True)
    return urllib.parse.urlunparse((scheme, netloc, path, "", query, ""))


def same_origin(base_url: str, url: str) -> bool:
    b = urllib.parse.urlparse(base_url)
    u = urllib.parse.urlparse(url)
    return (u.scheme, u.netloc) == (b.scheme, b.netloc)


def safe_join(base_url: str, maybe_url: str) -> str:
    return urllib.parse.urljoin(base_url.rstrip("/") + "/", maybe_url)


def _safe_request(
    session: requests.Session,
    method: str,
    url: str,
    *,
    timeout: float,
    allow_redirects: bool = True,
    **kwargs: Any,
) -> Optional[requests.Response]:
    try:
        return session.request(
            method=method,
            url=url,
            timeout=timeout,
            allow_redirects=allow_redirects,
            **kwargs,
        )
    except requests.RequestException:
        return None


def parse_robots(base_url: str, session: requests.Session, timeout: float = 5) -> Tuple[List[str], List[str]]:
    """Parse /robots.txt et retourne (allowed_paths, disallowed_paths)"""
    robots_url = safe_join(base_url, "/robots.txt")
    resp = _safe_request(session, "GET", robots_url, timeout=timeout)
    if not resp or resp.status_code != 200 or not resp.text:
        return [], []

    allowed: List[str] = []
    disallowed: List[str] = []
    for raw in resp.text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, _, val = line.partition(":")
        key = key.strip().lower()
        val = val.strip()
        if key == "allow":
            allowed.append(val)
        elif key == "disallow":
            disallowed.append(val)
    return allowed, disallowed


def build_robot_parser(base_url: str, session: requests.Session, timeout: float = 5) -> urllib.robotparser.RobotFileParser:
    rp = urllib.robotparser.RobotFileParser()
    robots_url = safe_join(base_url, "/robots.txt")
    resp = _safe_request(session, "GET", robots_url, timeout=timeout)
    if resp and resp.status_code == 200 and resp.text:
        rp.parse(resp.text.splitlines())
    else:
        rp.parse([])
    rp.set_url(robots_url)
    return rp


def parse_sitemap(base_url: str, session: requests.Session, timeout: float = 5) -> List[str]:
    """Parse /sitemap.xml et retourne les URLs trouvées"""
    sitemap_url = safe_join(base_url, "/sitemap.xml")
    resp = _safe_request(session, "GET", sitemap_url, timeout=timeout)
    if not resp or resp.status_code != 200 or not resp.text:
        return []

    text = resp.text.strip()
    if not text.startswith("<"):
        return []

    urls: List[str] = []
    try:
        root = ET.fromstring(text)
        for elem in root.iter():
            tag = elem.tag.lower()
            if tag.endswith("loc") and elem.text:
                urls.append(elem.text.strip())
    except ET.ParseError:
        return []

    return urls


def extract_urls_from_js(js_content: str, base_url: str) -> List[str]:
    """Extrait les URLs d'API depuis du code JavaScript (regex + patterns)"""
    # Keep it lightweight: find quoted strings that look like paths/URLs used in fetch/xhr.
    pattern = re.compile(
        r"""(?:
            fetch\(\s*(['"])(?P<u1>[^'"]+)\1 |
            axios\.\w+\(\s*(['"])(?P<u2>[^'"]+)\2 |
            \.open\(\s*(['"])\w+\3\s*,\s*(['"])(?P<u3>[^'"]+)\4
        )""",
        re.VERBOSE | re.IGNORECASE,
    )
    found: set[str] = set()
    for m in pattern.finditer(js_content):
        raw = m.group("u1") or m.group("u2") or m.group("u3")
        if not raw:
            continue
        if raw.startswith("http://") or raw.startswith("https://"):
            found.add(raw)
        elif raw.startswith("/"):
            found.add(safe_join(base_url, raw))
    return list(found)


def detect_api_prefix(base_url: str, session: requests.Session, timeout: float = 5) -> str:
    """Teste les préfixes courants et retourne celui qui répond (200/401/403/405/3xx)."""
    base = base_url.rstrip("/") + "/"
    best = ""
    for prefix in COMMON_API_PREFIXES:
        probe_path = prefix if prefix else "/"
        url = safe_join(base, probe_path.lstrip("/"))
        resp = _safe_request(session, "GET", url, timeout=timeout)
        if not resp:
            continue
        if resp.status_code in ALLOWED_STATUS_CODES:
            if prefix:
                return prefix
            best = ""
    return best


def detect_technology(base_url: str, session: requests.Session, timeout: float = 5) -> Dict[str, Optional[str]]:
    """Détecte la stack technique (headers, cookies, HTML patterns)"""
    tech: Dict[str, Optional[str]] = {"framework": None, "server": None, "language": None}
    resp = _safe_request(session, "GET", base_url, timeout=timeout)
    if not resp:
        return tech

    server = resp.headers.get("Server")
    x_powered = (resp.headers.get("X-Powered-By") or "").lower()
    tech["server"] = server

    body = (resp.text or "").lower()
    cookies = {c.lower(): v for c, v in resp.cookies.get_dict().items()}

    if "express" in x_powered:
        tech["framework"] = "Express"
        tech["language"] = "Node.js"
    if "php" in x_powered:
        tech["language"] = "PHP"
    if "asp.net" in x_powered:
        tech["framework"] = "ASP.NET"
        tech["language"] = "C#"

    if "__next" in body or "next_data" in body:
        tech["framework"] = tech["framework"] or "Next.js"
        tech["language"] = tech["language"] or "Node.js"
    if "csrftoken" in cookies:
        tech["framework"] = tech["framework"] or "Django"
        tech["language"] = tech["language"] or "Python"
    if server and "vercel" in server.lower():
        tech["server"] = "Vercel"
        tech["language"] = tech["language"] or "Node.js"

    return tech


def is_endpoint_valid(url: str, session: requests.Session, timeout: float = 5) -> Tuple[bool, int]:
    """Vérifie si endpoint valide → retourne (is_valid, status_code)"""
    resp = _safe_request(session, "HEAD", url, timeout=timeout)
    if not resp or resp.status_code >= 500:
        resp = _safe_request(session, "GET", url, timeout=timeout)
    if not resp:
        return False, 0

    code = resp.status_code
    if code in ALLOWED_STATUS_CODES:
        return True, code
    if code in EXCLUDED_STATUS_CODES:
        return False, code
    if 500 <= code <= 599:
        return False, code
    return False, code


class _LinkScriptParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: set[str] = set()
        self.scripts: set[str] = set()

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attrs_dict = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "a" and "href" in attrs_dict:
            self.hrefs.add(attrs_dict["href"])
        if tag.lower() == "script" and "src" in attrs_dict:
            self.scripts.add(attrs_dict["src"])


@dataclass(frozen=True)
class ValidEndpoint:
    url: str
    status: int
    method: str


def _guess_methods(url: str) -> List[str]:
    # Light heuristics: we keep GET always; add POST for auth-ish paths.
    u = url.lower()
    methods = ["GET"]
    if any(k in u for k in ["/login", "/signin", "/signup", "/auth", "/token", "/graphql"]):
        methods.append("POST")
    return methods


SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy",
]


def _make_finding(
    *,
    fid: str,
    severity: str,
    title: str,
    endpoint: str,
    method: str,
    parameter: Optional[str],
    payload: Optional[str],
    evidence: str,
    cvss_score: float,
    remediation: str,
    cwe_id: str,
) -> Dict[str, Any]:
    return {
        "id": fid,
        "severity": severity,
        "title": title,
        "endpoint": endpoint,
        "method": method,
        "parameter": parameter,
        "payload": payload,
        "evidence": evidence,
        "cvss_score": cvss_score,
        "remediation": remediation,
        "cwe_id": cwe_id,
        "timestamp": utc_now_iso(),
    }


class SmartSecurityScanner:
    def __init__(self, base_url: str, config: dict | None = None):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.discovered_endpoints: set[str] = set()
        self.valid_endpoints: List[ValidEndpoint] = []
        self.findings: List[Dict[str, Any]] = []
        self.config = config or {}
        self.stats = {"requests": 0, "duration": 0.0}

        self._sources = Counter()
        self._api_prefix: str = ""
        self._tech: Dict[str, Optional[str]] = {}
        self._started_at: str = ""
        self._completed_at: str = ""

        # Defaults (per spec)
        self.timeout_discovery = float(self.config.get("timeout_discovery", 5))
        self.timeout_scan = float(self.config.get("timeout_scan", 15))
        self.delay_discovery = float(self.config.get("rate_limit_discovery", 0.7))
        self.delay_scan = float(self.config.get("rate_limit_scan", 2.0))
        self.max_pages = int(self.config.get("crawler_max_pages", 30))
        self.max_depth = int(self.config.get("crawler_max_depth", 2))
        self.max_js_files = int(self.config.get("max_js_files", 12))

        # UA/Auth/Proxy
        self.session.headers["User-Agent"] = self.config.get("user_agent", DEFAULT_UA)
        if self.config.get("auth_token"):
            self.session.headers["Authorization"] = f"Bearer {self.config['auth_token']}"
        if self.config.get("cookie"):
            self.session.headers["Cookie"] = self.config["cookie"]
        if self.config.get("basic_auth"):
            # expects tuple(user, pass)
            self.session.auth = self.config["basic_auth"]
        if self.config.get("proxy"):
            proxy = self.config["proxy"]
            self.session.proxies.update({"http": proxy, "https": proxy})

    # ----------------------------
    # Logging (Rich console, 3 niveaux)
    # ----------------------------
    def _log(self, phase: str, msg: str, style: str = "white") -> None:
        """Logging avec Rich console"""
        if self.config.get("quiet"):
            return
        console.print(f"[{phase}] {msg}", style=style)

    def _recon(self, msg: str) -> None:
        self._log("RECON", msg, "cyan")

    def _valid(self, msg: str) -> None:
        self._log("VALID", msg, "green")

    def _scan(self, msg: str) -> None:
        self._log("SCAN", msg, "yellow")

    # ------------------------
    # PHASE 1 : Découverte
    # ------------------------
    def discover(self) -> List[str]:
        """PHASE 1 : Découverte des endpoints réels"""
        self._recon(f"Target: {self.base_url}")

        rp = build_robot_parser(self.base_url, self.session, timeout=self.timeout_discovery)
        allowed_paths, disallowed_paths = parse_robots(self.base_url, self.session, timeout=self.timeout_discovery)
        if disallowed_paths and not self.config.get("ignore_robots"):
            self._recon(f"robots.txt: {len(disallowed_paths)} disallowed (respecté)")
        elif disallowed_paths:
            self._recon(f"robots.txt: {len(disallowed_paths)} disallowed (ignoré)")

        self._tech = detect_technology(self.base_url, self.session, timeout=self.timeout_discovery)
        self._api_prefix = self.config.get("force_api_prefix") or detect_api_prefix(
            self.base_url, self.session, timeout=self.timeout_discovery
        )

        # 1) Crawler léger (HTML)
        crawled = self._crawl(rp=rp)
        self.discovered_endpoints.update(crawled)
        self._sources["crawler"] += len(crawled)

        # 2) sitemap.xml
        sm = parse_sitemap(self.base_url, self.session, timeout=self.timeout_discovery)
        sm_norm = [normalize_url(u) for u in sm if u.startswith(("http://", "https://"))]
        self.discovered_endpoints.update(sm_norm)
        self._sources["sitemap"] += len(sm_norm)

        # 3) descriptors (openapi/swagger/api.json)
        desc_urls = self._discover_from_descriptors()
        self.discovered_endpoints.update(desc_urls)
        self._sources["openapi"] += len(desc_urls)

        # 4) JS extraction (from home + discovered pages)
        js_urls = self._discover_from_js(rp=rp)
        self.discovered_endpoints.update(js_urls)
        self._sources["js_parser"] += len(js_urls)

        self._recon(f"Total endpoints découverts (brut): {len(self.discovered_endpoints)}")
        return list(self.discovered_endpoints)

    def _crawl(self, rp: urllib.robotparser.RobotFileParser) -> List[str]:
        base = self.base_url
        q: List[Tuple[str, int]] = [(base, 0)]
        seen: set[str] = set()
        out: set[str] = set()

        while q and len(seen) < self.max_pages:
            url, depth = q.pop(0)
            norm = normalize_url(url)
            if norm in seen:
                continue
            seen.add(norm)

            parsed = urllib.parse.urlparse(norm)
            if not self.config.get("ignore_robots") and not rp.can_fetch(self.session.headers.get("User-Agent", DEFAULT_UA), parsed.path or "/"):
                continue

            self._recon(f"Crawl d{depth}: {norm}")
            resp = _safe_request(self.session, "GET", norm, timeout=self.timeout_discovery)
            self.stats["requests"] += 1
            sleep_s(self.delay_discovery)
            if not resp:
                continue
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" not in ctype:
                continue

            out.add(norm)
            if depth >= self.max_depth:
                continue

            parser = _LinkScriptParser()
            try:
                parser.feed(resp.text or "")
            except Exception:
                continue

            for href in parser.hrefs:
                if not href:
                    continue
                nxt = safe_join(base, href)
                if same_origin(base, nxt):
                    q.append((nxt, depth + 1))

        return list(out)

    def _discover_from_descriptors(self) -> List[str]:
        found: set[str] = set()
        for p in COMMON_DESCRIPTOR_PATHS:
            url = safe_join(self.base_url, p)
            self._recon(f"Descriptor probe: {url}")
            resp = _safe_request(self.session, "GET", url, timeout=self.timeout_discovery)
            self.stats["requests"] += 1
            sleep_s(self.delay_discovery)
            if not resp or resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except ValueError:
                continue
            paths = data.get("paths") if isinstance(data, dict) else None
            if isinstance(paths, dict):
                for path in paths.keys():
                    if isinstance(path, str) and path.startswith("/"):
                        found.add(normalize_url(safe_join(self.base_url, path)))
        return list(found)

    def _discover_from_js(self, rp: urllib.robotparser.RobotFileParser) -> List[str]:
        # Fetch home HTML, collect <script src>, and parse a limited amount of JS
        home = self.base_url
        resp = _safe_request(self.session, "GET", home, timeout=self.timeout_discovery)
        self.stats["requests"] += 1
        sleep_s(self.delay_discovery)
        if not resp or not resp.text:
            return []

        parser = _LinkScriptParser()
        try:
            parser.feed(resp.text)
        except Exception:
            return []

        js_files: List[str] = []
        for src in parser.scripts:
            if not src:
                continue
            u = safe_join(self.base_url, src)
            if same_origin(self.base_url, u):
                js_files.append(normalize_url(u))
        js_files = js_files[: self.max_js_files]

        found: set[str] = set()
        for js_url in js_files:
            parsed = urllib.parse.urlparse(js_url)
            if not self.config.get("ignore_robots") and not rp.can_fetch(self.session.headers.get("User-Agent", DEFAULT_UA), parsed.path or "/"):
                continue
            self._recon(f"JS fetch: {js_url}")
            r = _safe_request(self.session, "GET", js_url, timeout=self.timeout_discovery)
            self.stats["requests"] += 1
            sleep_s(self.delay_discovery)
            if not r or r.status_code != 200:
                continue
            for u in extract_urls_from_js(r.text or "", self.base_url):
                if u.startswith(("http://", "https://")) and same_origin(self.base_url, u):
                    found.add(normalize_url(u))
        return list(found)

    # ------------------------
    # PHASE 2 : Validation
    # ------------------------
    def validate(self, endpoints: List[str]) -> List[ValidEndpoint]:
        """PHASE 2 : Filtrage des URLs valides"""
        self._valid(f"Entrée (brut): {len(endpoints)}")
        normalized = sorted({normalize_url(u) for u in endpoints if u.startswith(("http://", "https://"))})
        self._valid(f"Après normalisation/dédup: {len(normalized)}")

        valids: List[ValidEndpoint] = []
        excluded = 0

        for url in normalized:
            ok, status = is_endpoint_valid(url, self.session, timeout=self.timeout_discovery)
            self.stats["requests"] += 1
            sleep_s(self.delay_discovery)
            if ok:
                for m in _guess_methods(url):
                    valids.append(ValidEndpoint(url=url, status=status, method=m))
                self._valid(f"OK {status}: {url}")
            else:
                excluded += 1
                if self.config.get("verbose"):
                    self._valid(f"NO {status}: {url}")

        self.valid_endpoints = valids
        self._valid(f"Validés: {len(valids)} (endpoints+méthodes) | Exclus: {excluded}")
        return valids

    # ------------------------
    # PHASE 3 : Scan ciblé
    # ------------------------
    def scan(self, endpoints: List[ValidEndpoint]) -> List[Dict[str, Any]]:
        """PHASE 3 : Scan de sécurité ciblé"""
        self._scan(f"Endpoints à tester: {len(endpoints)}")

        findings: List[Dict[str, Any]] = []
        for ep in endpoints:
            self._scan(f"Testing {ep.method} {ep.url}")
            sleep_s(self.delay_scan)

            # Security headers (GET only)
            if ep.method == "GET":
                findings.extend(self._test_security_headers(ep))

            # Rate limiting POST (priorité)
            if ep.method == "POST":
                findings.extend(self._test_rate_limiting_post(ep))

            # SSTI probe (safe GET with q=payload)
            if ep.method in {"GET", "POST"}:
                findings.extend(self._test_ssti(ep))

            # Auth brute-force protected (very low attempts + only on login-ish)
            if ep.method == "POST" and any(k in ep.url.lower() for k in ["/login", "/signin", "/auth"]):
                findings.extend(self._test_auth_bruteforce_protected(ep))

        self.findings = findings
        return findings

    def _test_security_headers(self, ep: ValidEndpoint) -> List[Dict[str, Any]]:
        resp = _safe_request(self.session, "GET", ep.url, timeout=self.timeout_scan)
        self.stats["requests"] += 1
        if not resp:
            return []
        missing = [h for h in SECURITY_HEADERS if h not in resp.headers]
        if not missing:
            return []
        return [
            _make_finding(
                fid="HEADERS-001",
                severity="medium",
                title="Missing security headers",
                endpoint=urllib.parse.urlparse(ep.url).path or "/",
                method="GET",
                parameter=None,
                payload=None,
                evidence=f"Missing: {', '.join(missing)}",
                cvss_score=5.3,
                remediation="Add standard security headers (CSP, HSTS, XFO, XCTO, etc.).",
                cwe_id="CWE-693",
            )
        ]

    def _test_rate_limiting_post(self, ep: ValidEndpoint) -> List[Dict[str, Any]]:
        attempts = int(self.config.get("rate_limit_attempts", 6))
        payload = {"probe": "rate_limit"}
        codes: List[int] = []
        rl_headers_seen = 0

        for _ in range(attempts):
            resp = _safe_request(self.session, "POST", ep.url, timeout=self.timeout_scan, data=payload)
            self.stats["requests"] += 1
            sleep_s(float(self.config.get("rate_limit_probe_delay", 0.5)))
            if not resp:
                continue
            codes.append(resp.status_code)
            if any(h in resp.headers for h in ["Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining"]):
                rl_headers_seen += 1

        if len(codes) < max(3, attempts // 2):
            return []

        # Finding when all are 200/302 and no rate limit indicators.
        if rl_headers_seen == 0 and len(set(codes)) == 1 and codes[0] in {200, 302}:
            return [
                _make_finding(
                    fid="RATE-001",
                    severity="medium",
                    title="No obvious rate limiting on POST endpoint",
                    endpoint=urllib.parse.urlparse(ep.url).path or "/",
                    method="POST",
                    parameter=None,
                    payload=json.dumps(payload),
                    evidence=f"{len(codes)} responses with status {codes[0]} and no rate-limit headers",
                    cvss_score=5.0,
                    remediation="Implement rate limiting + lockout / CAPTCHA on sensitive POST endpoints.",
                    cwe_id="CWE-307",
                )
            ]
        return []

    def _test_ssti(self, ep: ValidEndpoint) -> List[Dict[str, Any]]:
        # Conservative: only on likely reflective endpoints to reduce noise
        likely = any(k in ep.url.lower() for k in ["/search", "/debug", "/template", "/render"])
        if not likely and not self.config.get("ssti_aggressive"):
            return []

        payloads = ["{{7*7}}", "${{7*7}}", "<%=7*7%>", "{{config.items()}}"]
        param = self.config.get("ssti_param", "q")

        for p in payloads:
            if ep.method == "GET":
                resp = _safe_request(self.session, "GET", ep.url, timeout=self.timeout_scan, params={param: p})
            else:
                resp = _safe_request(self.session, "POST", ep.url, timeout=self.timeout_scan, data={param: p})
            self.stats["requests"] += 1
            if not resp or not resp.text:
                continue
            body = resp.text
            # Very simple indicator: "49" in body can be false positive; require nearby markers.
            if "49" in body and ("{{" not in body and "7*7" not in body):
                return [
                    _make_finding(
                        fid="SSTI-001",
                        severity="high",
                        title="Possible Server-Side Template Injection (heuristic)",
                        endpoint=urllib.parse.urlparse(ep.url).path or "/",
                        method=ep.method,
                        parameter=param,
                        payload=p,
                        evidence="Response contains '49' after template-like payload; verify manually.",
                        cvss_score=8.0,
                        remediation="Avoid rendering untrusted input; use safe template APIs and strict validation.",
                        cwe_id="CWE-94",
                    )
                ]
        return []

    def _test_auth_bruteforce_protected(self, ep: ValidEndpoint) -> List[Dict[str, Any]]:
        # Safe/low-impact: 3 attempts only
        attempts = [
            {"username": "testuser", "password": "wrongpass1"},
            {"username": "testuser", "password": "wrongpass2"},
            {"username": "testuser", "password": "wrongpass3"},
        ]
        codes: List[int] = []
        bodies: List[str] = []
        for data in attempts:
            resp = _safe_request(self.session, "POST", ep.url, timeout=self.timeout_scan, data=data)
            self.stats["requests"] += 1
            sleep_s(1.0)
            if not resp:
                continue
            codes.append(resp.status_code)
            bodies.append((resp.text or "")[:400])

        if len(codes) < 2:
            return []

        # If responses leak technical details (common mistake)
        if any(re.search(r"(sql|exception|traceback|stack\s*trace)", b, re.IGNORECASE) for b in bodies):
            return [
                _make_finding(
                    fid="AUTH-002",
                    severity="medium",
                    title="Verbose error messages on authentication failures",
                    endpoint=urllib.parse.urlparse(ep.url).path or "/",
                    method="POST",
                    parameter="username/password",
                    payload="3 invalid attempts",
                    evidence="Auth failure responses contain technical keywords (SQL/exception/traceback).",
                    cvss_score=4.0,
                    remediation="Return generic error messages; log details server-side only.",
                    cwe_id="CWE-209",
                )
            ]

        # If status codes vary a lot on invalid creds, can be user enumeration / inconsistent handling
        if len(set(codes)) > 1:
            return [
                _make_finding(
                    fid="AUTH-001",
                    severity="medium",
                    title="Inconsistent responses on invalid login attempts",
                    endpoint=urllib.parse.urlparse(ep.url).path or "/",
                    method="POST",
                    parameter="username/password",
                    payload="3 invalid attempts",
                    evidence=f"Different status codes observed: {sorted(set(codes))}",
                    cvss_score=4.3,
                    remediation="Use uniform responses for invalid credentials; implement lockout and rate limiting.",
                    cwe_id="CWE-307",
                )
            ]

        return []

    # ------------------------
    # Rapport
    # ------------------------
    def _summarize_findings(self) -> Dict[str, Any]:
        by_sev = Counter(f.get("severity", "info") for f in self.findings)
        total = sum(by_sev.values())
        weights = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.3, "info": 0.1}
        if total == 0:
            risk = 0.0
        else:
            risk = min(10.0, round((sum(weights.get(s, 0.1) * c for s, c in by_sev.items()) / total) * 10, 2))
        return {"total_findings": total, "by_severity": dict(by_sev), "risk_score": risk}

    def generate_report(self) -> Dict[str, Any]:
        """Génère le rapport final structuré"""
        recon_duration = self.stats["duration"]
        return {
            "target": {"url": self.base_url, "technology": self._tech, "api_prefix_detected": self._api_prefix},
            "recon": {
                "urls_discovered": len(self.discovered_endpoints),
                "sources": dict(self._sources),
                "urls_validated": len({(v.url, v.method) for v in self.valid_endpoints}),
                "urls_excluded": max(0, len(self.discovered_endpoints) - len({v.url for v in self.valid_endpoints})),
                "duration_seconds": round(float(recon_duration), 2),
            },
            "scan": {
                "endpoints_tested": len(self.valid_endpoints),
                "findings": self.findings,
                "summary": self._summarize_findings(),
                "duration_seconds": round(float(recon_duration), 2),
            },
            "metadata": {
                "scanner_version": "1.0.0",
                "total_requests": int(self.stats["requests"]),
                "started_at": self._started_at,
                "completed_at": self._completed_at,
            },
        }

    def run(self) -> Dict[str, Any]:
        """Orchestration complète : discover → validate → scan → report"""
        self._started_at = utc_now_iso()
        start = time.time()
        discovered = self.discover()
        valid = self.validate(discovered)
        _ = self.scan(valid)
        self.stats["duration"] = time.time() - start
        self._completed_at = utc_now_iso()
        return self.generate_report()


def build_config_from_args(args: argparse.Namespace) -> Dict[str, Any]:
    """Construit la configuration depuis les arguments CLI (déprécié)."""
    cfg: Dict[str, Any] = {
        "ignore_robots": bool(args.ignore_robots),
        "auth_token": args.auth_token,
        "cookie": args.cookie,
        "proxy": args.proxy,
        "force_api_prefix": args.force_api_prefix,
        "verbose": bool(args.verbose),
        "quiet": bool(args.quiet),
        "timeout_discovery": 5,
        "timeout_scan": 15,
        "rate_limit_discovery": 0.7,
        "rate_limit_scan": 2.0,
    }
    if args.basic_user and args.basic_pass is not None:
        cfg["basic_auth"] = (args.basic_user, args.basic_pass)
    return cfg


def interactive_wizard() -> Tuple[str, Dict[str, Any]]:
    """Wizard interactif avec Rich interface."""
    print_banner()
    
    console.print(Panel.fit(
        "🛡️  Smart Security Scanner — Interface Interactive\n"
        "Scan intelligent en 3 phases avec détection de vulnérabilités ciblées",
        title="PFE Smart Scanner"
    ))
    
    # Afficher la configuration disponible
    display_scan_config()
    
    # URL cible
    target = get_target_url()
    
    # Configuration du scan
    options = configure_scan_options()
    
    # Confirmation
    if not confirm_scan(target, options):
        console.print("[yellow]❌ Scan annulé[/yellow]")
        raise KeyboardInterrupt("Scan annulé par l'utilisateur")
    
    return target, options


def main() -> int:
    """Fonction principale avec interface CLI améliorée."""
    try:
        # Parser pour arguments CLI
        parser = argparse.ArgumentParser(
            description="Smart Security Scanner (3 phases: discover -> validate -> scan)",
            epilog=(
                "Exemples:\n"
                "  python smart_scanner.py --target https://example.com -v\n"
                "  python smart_scanner.py   (mode interactif)"
            ),
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument("--target", help="URL cible (si absent: mode interactif)")
        parser.add_argument("--output", help="Fichier de sortie (optionnel, sauvegarde auto dans orchestrator_results)")
        parser.add_argument("--ignore-robots", action="store_true", help="Ignorer robots.txt")
        parser.add_argument("--auth-token", help="Token Bearer")
        parser.add_argument("--cookie", help="Cookie brut")
        parser.add_argument("--basic-user", help="Basic auth user")
        parser.add_argument("--basic-pass", help="Basic auth pass")
        parser.add_argument("--proxy", help="Proxy HTTP")
        parser.add_argument("--force-api-prefix", help="Force un préfixe API")
        parser.add_argument("--verbose", "-v", action="store_true", help="Mode verbeux")
        parser.add_argument("--quiet", action="store_true", help="Silencieux")
        parser.add_argument("--timeout-discovery", type=int, default=5, help="Timeout découverte")
        parser.add_argument("--timeout-scan", type=int, default=15, help="Timeout scan")
        parser.add_argument("--max-pages", type=int, default=30, help="Max pages à crawler")
        parser.add_argument("--max-js-files", type=int, default=12, help="Max fichiers JS")
        
        args = parser.parse_args()
        
        # Mode interactif si pas de target
        if not args.target:
            target, options = interactive_wizard()
        else:
            # Mode CLI avec arguments
            target = args.target
            options = {
                "ignore_robots": args.ignore_robots,
                "verbose": args.verbose,
                "quiet": args.quiet,
                "timeout_discovery": args.timeout_discovery,
                "timeout_scan": args.timeout_scan,
                "max_pages": args.max_pages,
                "max_js_files": args.max_js_files,
                "auth_token": args.auth_token,
                "cookie": args.cookie,
                "proxy": args.proxy,
                "force_api_prefix": args.force_api_prefix,
            }
            
            # Basic auth
            if args.basic_user and args.basic_pass is not None:
                options["basic_auth"] = (args.basic_user, args.basic_pass)
        
        # Configuration du scanner
        cfg = options
        scanner = SmartSecurityScanner(target, cfg)
        
        # Lancement du scan avec progression
        console.print(f"\n[bold green]🚀 Lancement du Smart Scan sur {target}...[/bold green]\n")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeRemainingColumn(),
            console=console
        ) as progress:
            
            # Phase 1: Découverte
            task_discover = progress.add_task("🔍 Phase 1: Découverte...", total=100)
            discovered = scanner.discover()
            progress.update(task_discover, completed=100)
            
            # Phase 2: Validation
            task_validate = progress.add_task("✅ Phase 2: Validation...", total=100)
            valid = scanner.validate(discovered)
            progress.update(task_validate, completed=100)
            
            # Phase 3: Scan
            task_scan = progress.add_task("🚨 Phase 3: Scan de sécurité...", total=100)
            findings = scanner.scan(valid)
            progress.update(task_scan, completed=100)
        
        # Génération du rapport
        report = scanner.generate_report()
        
        # Affichage des résultats
        print_smart_summary(console, report)
        
        # Sauvegarde automatique dans orchestrator_results
        json_path, html_path = save_smart_report(report, "orchestrator_results")
        
        console.print(f"\n[green]� Rapports enregistrés dans : [bold]orchestrator_results[/bold][/green]")
        console.print(f"   • JSON: {json_path.name}")
        console.print(f"   • HTML: {html_path.name}")
        
        # Statistiques finales
        summary = report.get("scan", {}).get("summary", {})
        critical = summary.get("by_severity", {}).get("critical", 0)
        high = summary.get("by_severity", {}).get("high", 0)
        
        if critical > 0:
            console.print(f"\n[bold red]🚨 {critical} vulnérabilité(s) CRITIQUE(S) détectée(s) ![/bold red]")
        elif high > 0:
            console.print(f"\n[bold yellow]⚠️  {high} vulnérabilité(s) ÉLEVÉE(S) détectée(s)[/bold yellow]")
        else:
            console.print("\n[bold green]✅ Aucune vulnérabilité critique détectée[/bold green]")
        
        # Sauvegarde optionnelle dans fichier personnalisé si spécifié
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            console.print(f"\n[dim]📁 Rapport également sauvegardé dans : {args.output}[/dim]")
        
        return 0
        
    except KeyboardInterrupt:
        console.print("\n[yellow]❌ Scan interrompu par l'utilisateur[/yellow]")
        return 1
    except Exception as e:
        console.print(f"\n[red]❌ Erreur : {e}[/red]")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

