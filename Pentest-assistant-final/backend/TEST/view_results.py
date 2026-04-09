#!/usr/bin/env python3
"""
Visualiseur de résultats pour le Hybrid Security Scanner
"""

import json
import sys
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree
from rich import box

console = Console()

def load_scan_data(data_dir: Path) -> List[Dict[str, Any]]:
    """Charge tous les fichiers de scan"""
    scan_files = []
    
    # Chercher tous les fichiers JSON de scan
    for file_path in data_dir.glob("*.json"):
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                data["file_name"] = file_path.name
                scan_files.append(data)
        except Exception as e:
            console.print(f"[red]Erreur lors du chargement de {file_path.name}: {e}[/red]")
    
    return scan_files

def display_scan_overview(scan_files: List[Dict[str, Any]]):
    """Affiche un aperçu de tous les scans"""
    
    table = Table(title="📊 Historique des Scans", show_header=True, header_style="bold cyan")
    table.add_column("Scan ID", style="green", width=15)
    table.add_column("Date", style="white", width=16)
    table.add_column("Type", style="yellow", width=12)
    table.add_column("Cible", style="cyan", width=30)
    table.add_column("URLs", style="white", width=8)
    table.add_column("Findings", style="red", width=10)
    
    for scan in scan_files:
        scan_id = scan.get("scan_id", "N/A")
        timestamp = scan.get("timestamp", "N/A")
        
        # Formatter la date
        if len(timestamp) >= 8:
            date_str = f"{timestamp[6:8]}/{timestamp[4:6]}/{timestamp[:4]} {timestamp[9:11]}:{timestamp[11:13]}"
        else:
            date_str = timestamp
        
        scan_type = "Smart" if "smart" in scan.get("file_name", "") else "Simple" if "simple" in scan.get("file_name", "") else "Hybrid"
        
        target = scan.get("target_url", scan.get("target", {}).get("url", "N/A"))
        if len(target) > 28:
            target = target[:25] + "..."
        
        urls_count = 0
        findings_count = 0
        
        if scan_type == "Smart":
            urls_count = scan.get("recon", {}).get("urls_discovered", 0)
            findings_count = len(scan.get("scan", {}).get("findings", []))
        elif scan_type == "Simple":
            findings_count = scan.get("summary", {}).get("total_findings", 0)
        elif scan_type == "Hybrid":
            urls_count = scan.get("phases", {}).get("phase_1_smart_discovery", {}).get("urls_discovered", 0)
            findings_count = scan.get("overall_summary", {}).get("total_findings", 0)
        
        table.add_row(scan_id, date_str, scan_type, target, str(urls_count), str(findings_count))
    
    console.print(table)
    console.print()

def display_detailed_scan(scan_data: Dict[str, Any]):
    """Affiche les détails d'un scan spécifique"""
    
    scan_id = scan_data.get("scan_id", "N/A")
    file_name = scan_data.get("file_name", "")
    
    if "hybrid" in file_name:
        display_hybrid_details(scan_data)
    elif "smart" in file_name:
        display_smart_details(scan_data)
    elif "simple" in file_name:
        display_simple_details(scan_data)
    else:
        console.print(f"[yellow]Type de scan non reconnu: {file_name}[/yellow]")

def display_smart_details(scan_data: Dict[str, Any]):
    """Affiche les détails d'un Smart Scan"""
    
    target = scan_data.get("target", {})
    recon = scan_data.get("recon", {})
    scan_phase = scan_data.get("scan", {})
    findings = scan_phase.get("findings", [])
    summary = scan_phase.get("summary", {})
    
    console.print(Panel.fit(
        f"📊 Détails du Smart Scan\n"
        f"   • Cible: {target.get('url', 'N/A')}\n"
        f"   • URLs découvertes: {recon.get('urls_discovered', 0)}\n"
        f"   • URLs validées: {recon.get('urls_validated', 0)}\n"
        f"   • Endpoints testés: {scan_phase.get('endpoints_tested', 0)}\n"
        f"   • Findings: {len(findings)}\n"
        f"   • Score de risque: {summary.get('risk_score', 0)}/10",
        title=f"🔍 Smart Scan - {scan_data.get('scan_id', 'N/A')}"
    ))
    
    # Sources de découverte
    sources = recon.get("sources", {})
    if sources:
        console.print("\n[bold cyan]📈 Sources de découverte:[/bold cyan]")
        for source, count in sources.items():
            console.print(f"   • {source.title()}: {count} URLs")
    
    # Findings
    if findings:
        console.print(f"\n[bold red]🚨 Findings ({len(findings)}):[/bold red]")
        for i, finding in enumerate(findings[:5], 1):  # Limiter à 5 pour la lisibilité
            severity = finding.get("severity", "info")
            title = finding.get("title", "Sans titre")
            endpoint = finding.get("endpoint", "N/A")
            console.print(f"   {i}. [{severity.upper()}] {title}")
            console.print(f"      📍 {endpoint}")
        
        if len(findings) > 5:
            console.print(f"   ... et {len(findings) - 5} autres findings")

def display_simple_details(scan_data: Dict[str, Any]):
    """Affiche les détails d'un Simple Scan"""
    
    engines = scan_data.get("engines_used", [])
    targets = scan_data.get("targets_tested", 0)
    findings = scan_data.get("findings", [])
    summary = scan_data.get("summary", {})
    
    console.print(Panel.fit(
        f"🛡️  Détails du Simple Scan\n"
        f"   • Moteurs utilisés: {', '.join(engines)}\n"
        f"   • Cibles testées: {targets}\n"
        f"   • Findings: {len(findings)}\n"
        f"   • Score de risque: Calculé",
        title=f"🛡️ Simple Scan - {scan_data.get('scan_id', 'N/A')}"
    ))
    
    # Findings
    if findings:
        console.print(f"\n[bold red]🚨 Findings ({len(findings)}):[/bold red]")
        for i, finding in enumerate(findings[:5], 1):
            engine = finding.get("engine", "N/A")
            severity = finding.get("severity", "info")
            title = finding.get("title", "Sans titre")
            console.print(f"   {i}. [{severity.upper()}] {title}")
            console.print(f"      🔧 Moteur: {engine}")

def display_hybrid_details(scan_data: Dict[str, Any]):
    """Affiche les détails d'un scan hybride"""
    
    phases = scan_data.get("phases", {})
    phase1 = phases.get("phase_1_smart_discovery", {})
    phase2 = phases.get("phase_2_simple_scan", {})
    overall = scan_data.get("overall_summary", {})
    
    console.print(Panel.fit(
        f"🔍 Détails du Scan Hybride\n"
        f"   • Phase 1 (Smart): {phase1.get('urls_discovered', 0)} URLs, {phase1.get('findings_count', 0)} findings\n"
        f"   • Phase 2 (Simple): {len(phase2.get('engines_used', []))} moteurs, {phase2.get('total_findings', 0)} findings\n"
        f"   • Total findings: {overall.get('total_findings', 0)}\n"
        f"   • Score de risque global: {overall.get('overall_risk_score', 0)}/10",
        title=f"🚀 Hybrid Scan - {scan_data.get('scan_id', 'N/A')}"
    ))
    
    # Phase 1 détails
    console.print(f"\n[bold cyan]🔍 Phase 1 - Smart Discovery:[/bold cyan]")
    console.print(f"   • URLs découvertes: {phase1.get('urls_discovered', 0)}")
    console.print(f"   • URLs validées: {phase1.get('urls_validated', 0)}")
    console.print(f"   • Findings: {phase1.get('findings_count', 0)}")
    console.print(f"   • Score de risque: {phase1.get('risk_score', 0)}/10")
    
    # Phase 2 détails
    console.print(f"\n[bold green]🛡️  Phase 2 - Simple Scan:[/bold green]")
    engines = phase2.get('engines_used', [])
    if engines:
        console.print(f"   • Moteurs: {', '.join(engines)}")
    console.print(f"   • Findings: {phase2.get('total_findings', 0)}")

def select_scan(scan_files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Permet de sélectionner un scan à détailler"""
    
    if not scan_files:
        console.print("[yellow]Aucun fichier de scan trouvé[/yellow]")
        return None
    
    console.print("\n[bold cyan]🎯 Sélectionnez un scan à détailler:[/bold cyan]")
    
    for i, scan in enumerate(scan_files, 1):
        scan_id = scan.get("scan_id", "N/A")
        file_name = scan.get("file_name", "")
        scan_type = "Smart" if "smart" in file_name else "Simple" if "simple" in file_name else "Hybrid"
        target = scan.get("target_url", scan.get("target", {}).get("url", "N/A"))
        
        console.print(f"   {i}. [{scan_type}] {scan_id} - {target}")
    
    while True:
        try:
            choice = input("\nEntrez le numéro du scan (ou 0 pour quitter): ").strip()
            if choice == "0":
                return None
            
            choice_num = int(choice)
            if 1 <= choice_num <= len(scan_files):
                return scan_files[choice_num - 1]
            else:
                console.print("[red]❌ Numéro invalide[/red]")
        except ValueError:
            console.print("[red]❌ Veuillez entrer un nombre[/red]")

def main():
    """Fonction principale"""
    
    data_dir = Path(__file__).parent / "data_url"
    
    if not data_dir.exists():
        console.print(f"[red]❌ Dossier {data_dir} introuvable[/red]")
        return 1
    
    console.print("[bold cyan]🔍 Visualiseur de Résultats - Hybrid Security Scanner[/bold cyan]")
    
    # Charger tous les scans
    scan_files = load_scan_data(data_dir)
    
    if not scan_files:
        console.print("[yellow]❌ Aucun fichier de scan trouvé dans data_url/[/yellow]")
        return 0
    
    # Afficher l'aperçu
    display_scan_overview(scan_files)
    
    # Permettre la sélection détaillée
    selected_scan = select_scan(scan_files)
    
    if selected_scan:
        console.print("\n")
        display_detailed_scan(selected_scan)
    
    console.print("\n[green]✅ Visualisation terminée[/green]")
    return 0

if __name__ == "__main__":
    sys.exit(main())
