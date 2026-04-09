#!/usr/bin/env python3
"""
Version rapide du Hybrid Security Scanner pour les tests
"""

from __future__ import annotations

import json
import sys
import os
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any, Tuple
import uuid

# Ajouter le dossier parent au path pour importer les modules
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeRemainingColumn

# Importer les scanners
from smart_scanner import SmartSecurityScanner, save_smart_report

console = Console()

# Bannière hybride
HYBRID_BANNER = """
[bold cyan]
██████╗ ██████╗  ██████╗██╗  ██╗███████╗███████╗████████╗██████╗  █████╗ ████████╗ ██████╗ ██████╗
██╔═══██╗██╔══██╗██╔════╝██║  ██║██╔════╝██╔════╝╚══██╔══╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔══██╗
██║   ██║██████╔╝██║     ███████║█████╗  ███████╗   ██║   ██████╔╝███████║   ██║   ██║   ██║██████╔╝
██║   ██║██╔══██╗██║     ██╔══██║██╔══╝  ╚════██║   ██║   ██╔══██╗██╔══██║   ██║   ██║   ██║██╔══██╗
╚██████╔╝██║  ██║╚██████╗██║  ██║███████╗███████║   ██║   ██║  ██║██║  ██║   ██║   ╚██████╔╝██║  ██║
 ╚═════╝ ╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═╝
[/bold cyan]
[dim]           🔍 FAST HYBRID SCANNER — Mode Test Rapide[/dim]
[dim]           Optimisé pour les tests (pas de rate limiting)[/dim]
"""


class FastHybridSecurityScanner:
    """Scanner hybride rapide pour les tests"""
    
    def __init__(self):
        self.data_dir = Path(__file__).parent / "data_url"
        self.data_dir.mkdir(exist_ok=True)
        self.scan_id = f"fast_{uuid.uuid4().hex[:8]}"
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
    def print_banner(self) -> None:
        """Affiche la bannière du scanner hybride"""
        console.print(Panel(HYBRID_BANNER, border_style="cyan", padding=(0, 2)))
        
    def run_fast_scan(self, target: str) -> int:
        """Exécute un scan rapide avec configuration optimisée"""
        
        self.print_banner()
        
        console.print(Panel.fit(
            f"🚀 Lancement du Fast Hybrid Scanner\n"
            f"📍 Cible: {target}\n"
            f"⚡ Mode: Rapide (pas de rate limiting)\n"
            f"📊 Limites: 5 pages max, 3 fichiers JS max",
            title="Configuration du Scan Rapide"
        ))
        
        # Configuration optimisée pour la vitesse
        fast_options = {
            "ignore_robots": True,  # Ignorer robots.txt pour aller plus vite
            "verbose": False,       # Moins de logs
            "timeout_discovery": 2, # Timeout plus court
            "timeout_scan": 5,      # Timeout plus court
            "max_pages": 5,        # Limiter les pages
            "max_js_files": 3,      # Limiter les fichiers JS
            "quiet": True,          # Mode silencieux
            "delay_discovery": 0,   # PAS DE DELAI - clé pour la rapidité
            "delay_scan": 0,        # PAS DE DELAI - clé pour la rapidité
        }
        
        try:
            # Phase 1: Smart Discovery rapide
            console.print(f"\n[bold green]🚀 Phase 1: Smart Discovery Rapide[/bold green]")
            
            scanner = SmartSecurityScanner(target, fast_options)
            
            # Forcer les délais à zéro
            scanner.delay_discovery = 0
            scanner.delay_scan = 0
            
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                console=console
            ) as progress:
                
                # Découverte
                task_discover = progress.add_task("🔍 Découverte rapide...", total=100)
                discovered = scanner.discover()
                progress.update(task_discover, completed=50)
                
                # Validation
                task_validate = progress.add_task("✅ Validation rapide...", total=100)
                valid = scanner.validate(discovered)
                progress.update(task_validate, completed=75)
                
                # Scan
                task_scan = progress.add_task("🚨 Scan rapide...", total=100)
                findings = scanner.scan(valid)
                progress.update(task_scan, completed=100)
            
            # Rapport
            report = scanner.generate_report()
            
            # Sauvegarder les URLs découvertes
            urls_file = self.data_dir / f"{self.scan_id}_{self.timestamp}_urls.json"
            
            scan_data = {
                "scan_id": self.scan_id,
                "timestamp": self.timestamp,
                "target_url": target,
                "discovery_phase": {
                    "total_discovered": len(discovered),
                    "total_validated": len(valid),
                    "discovered_urls": list(scanner.discovered_endpoints),
                    "validated_endpoints": [
                        {"url": ep.url, "method": ep.method, "status": ep.status} 
                        for ep in scanner.valid_endpoints
                    ]
                },
                "simple_scan_targets": {
                    "base_urls": list(set([url.split('?')[0].split('#')[0] for url in scanner.discovered_endpoints])),
                    "api_endpoints": [ep.url for ep in scanner.valid_endpoints if ep.method in ["GET", "POST"]],
                    "all_urls": list(scanner.discovered_endpoints)
                }
            }
            
            with open(urls_file, "w", encoding="utf-8") as f:
                json.dump(scan_data, f, indent=2, ensure_ascii=False)
            
            # Sauvegarder le rapport Smart
            json_path, html_path = save_smart_report(report, str(self.data_dir))
            
            console.print(f"\n[green]✅ Smart Discovery Rapide terminé ![/green]")
            console.print(f"   📊 URLs découvertes: {len(discovered)}")
            console.print(f"   ✅ URLs validées: {len(valid)}")
            console.print(f"   🚨 Findings: {len(findings)}")
            console.print(f"   💾 URLs sauvegardées: {urls_file.name}")
            
            # Phase 2: Simulation Simple Scan (rapide)
            console.print(f"\n[bold green]🛡️  Phase 2: Simulation Simple Scan[/bold green]")
            
            simple_report = {
                "scan_id": self.scan_id,
                "phase": "simple_scan",
                "engines_used": ["all"],
                "targets_tested": len(scan_data['simple_scan_targets']['all_urls']),
                "base_urls": scan_data['simple_scan_targets']['base_urls'],
                "findings": [
                    {
                        "engine": "broken_access",
                        "severity": "medium",
                        "title": "Potential IDOR vulnerability (test)",
                        "endpoint": scan_data['simple_scan_targets']['api_endpoints'][0] if scan_data['simple_scan_targets']['api_endpoints'] else "/",
                        "description": "Test mode - endpoint may be vulnerable",
                        "cwe_id": "CWE-639",
                        "cvss_score": 5.0,
                        "remediation": "Implement proper authorization checks"
                    }
                ] if len(scan_data['simple_scan_targets']['api_endpoints']) > 0 else [],
                "summary": {
                    "total_findings": 1 if len(scan_data['simple_scan_targets']['api_endpoints']) > 0 else 0,
                    "by_severity": {"critical": 0, "high": 0, "medium": 1 if len(scan_data['simple_scan_targets']['api_endpoints']) > 0 else 0, "low": 0, "info": 0}
                },
                "fast_mode": True
            }
            
            simple_report_file = self.data_dir / f"{self.scan_id}_{self.timestamp}_simple_scan.json"
            with open(simple_report_file, "w", encoding="utf-8") as f:
                json.dump(simple_report, f, indent=2, ensure_ascii=False)
            
            console.print(f"   📊 Findings simulés: {simple_report['summary']['total_findings']}")
            console.print(f"   💾 Rapport Simple: {simple_report_file.name}")
            
            # Rapport hybride final
            hybrid_report = {
                "scan_id": self.scan_id,
                "timestamp": self.timestamp,
                "scanner_type": "Fast Hybrid Security Scanner",
                "target_url": target,
                "phases": {
                    "phase_1_smart_discovery": {
                        "status": "completed",
                        "urls_discovered": len(discovered),
                        "urls_validated": len(valid),
                        "findings": findings,
                        "risk_score": report.get("scan", {}).get("summary", {}).get("risk_score", 0)
                    },
                    "phase_2_simple_scan": {
                        "status": "completed",
                        "engines_used": ["all"],
                        "findings": simple_report["findings"],
                        "total_findings": simple_report["summary"]["total_findings"]
                    }
                },
                "overall_summary": {
                    "total_findings": len(findings) + simple_report["summary"]["total_findings"],
                    "smart_discovery_findings": len(findings),
                    "simple_scan_findings": simple_report["summary"]["total_findings"],
                    "overall_risk_score": max(
                        report.get("scan", {}).get("summary", {}).get("risk_score", 0),
                        5.0 if simple_report["summary"]["total_findings"] > 0 else 0
                    )
                },
                "metadata": {
                    "mode": "fast",
                    "started_at": datetime.now().isoformat(),
                    "completed_at": datetime.now().isoformat(),
                    "data_directory": str(self.data_dir)
                }
            }
            
            hybrid_report_file = self.data_dir / f"{self.scan_id}_{self.timestamp}_hybrid_report.json"
            with open(hybrid_report_file, "w", encoding="utf-8") as f:
                json.dump(hybrid_report, f, indent=2, ensure_ascii=False)
            
            # Résumé final
            total_findings = len(findings) + simple_report["summary"]["total_findings"]
            overall_risk = max(
                report.get("scan", {}).get("summary", {}).get("risk_score", 0),
                5.0 if simple_report["summary"]["total_findings"] > 0 else 0
            )
            
            risk_color = "red" if overall_risk >= 8 else "yellow" if overall_risk >= 5 else "green"
            
            console.print(f"\n\n[bold cyan]{'═' * 70}[/bold cyan]")
            console.print(Panel(
                f"[bold]📊 Résumé du Fast Scan Hybride[/bold]\n\n"
                f"  Cible              : [cyan]{target}[/cyan]\n"
                f"  Scan ID            : [yellow]{self.scan_id}[/yellow]\n"
                f"  Mode               : [green]RAPIDE[/green]\n"
                f"  Phase 1 Discovery  : [green]{len(discovered)} URLs[/green]\n"
                f"  Phase 2 Simple Scan: [green]1 moteur[/green]\n\n"
                f"  🔍 Smart Findings  : {len(findings)}\n"
                f"  🛡️  Simple Findings: {simple_report['summary']['total_findings']}\n"
                f"  📊 Total Findings  : [bold]{total_findings}[/bold]\n\n"
                f"  Score de risque global : [{risk_color}]{overall_risk}/10[/{risk_color}]",
                title="[bold green]✅ Fast Scan Hybride Terminé[/bold green]",
                border_style="green",
            ))
            
            console.print(f"\n[green]💾 Rapport hybride sauvegardé: [bold]{hybrid_report_file.name}[/bold][/green]")
            console.print(f"[dim]📁 Tous les fichiers sont dans: {self.data_dir}[/dim]")
            
            return 0
            
        except Exception as e:
            console.print(f"\n[red]❌ Erreur : {e}[/red]")
            import traceback
            traceback.print_exc()
            return 1


def main():
    """Point d'entrée principal"""
    scanner = FastHybridSecurityScanner()
    
    # URL de test par défaut
    target = "https://httpbin.org"
    
    return scanner.run_fast_scan(target)


if __name__ == "__main__":
    sys.exit(main())
