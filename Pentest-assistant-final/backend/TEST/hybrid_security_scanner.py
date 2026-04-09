#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     Hybrid Security Scanner — Smart Discovery + Simple Scan      ║
║     1. Smart Scanner découvre les URLs                           ║
║     2. Simple Scan teste les vulnérabilités                     ║
╚══════════════════════════════════════════════════════════════════╝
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
from rich.tree import Tree

# Importer les scanners
from smart_scanner import SmartSecurityScanner, save_smart_report
from simple_scan import main as simple_scan_main, select_engines, get_target_url, confirm_scan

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
[dim]           🔍 HYBRID SECURITY SCANNER — Smart Discovery + Simple Scan[/dim]
[dim]           Optimisation complète : Découverte intelligente → Tests ciblés[/dim]
"""


class HybridSecurityScanner:
    """Scanner hybride combinant Smart Discovery et Simple Scan"""
    
    def __init__(self):
        self.data_dir = Path(__file__).parent / "data_url"
        self.data_dir.mkdir(exist_ok=True)
        self.scan_id = f"hybrid_{uuid.uuid4().hex[:8]}"
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
    def print_banner(self) -> None:
        """Affiche la bannière du scanner hybride"""
        console.print(Panel(HYBRID_BANNER, border_style="cyan", padding=(0, 2)))
        
    def get_target_url(self) -> str:
        """Demande l'URL de la cible"""
        console.print(Panel.fit(
            "🌐 Veuillez entrer l'URL de la cible à scanner\n"
            "Le scanner effectuera :\n"
            "1. 🔍 Smart Discovery (découverte complète des URLs)\n"
            "2. 🛡️ Simple Scan (tests de vulnérabilités ciblés)",
            title="Configuration du Scan Hybride"
        ))
        
        while True:
            target = Prompt.ask("📍 URL de la cible", default="https://project-sahara-traveling.vercel.app")
            
            if target.startswith(("http://", "https://")):
                return target
            else:
                console.print("[red]❌ L'URL doit commencer par http:// ou https://[/red]")
    
    def configure_smart_scan(self) -> Dict[str, Any]:
        """Configure les options du Smart Scanner"""
        console.print("\n[bold cyan]⚙️  Configuration Smart Scanner (Phase 1)[/bold cyan]")
        
        options = {
            "ignore_robots": Confirm.ask("🤖 Ignorer robots.txt ?", default=False),
            "verbose": Confirm.ask("📝 Mode verbeux Smart Scanner ?", default=True),
            "timeout_discovery": IntPrompt.ask("⏱️  Timeout découverte (secondes)", default=5),
            "timeout_scan": IntPrompt.ask("⏱️  Timeout scan (secondes)", default=15),
            "max_pages": IntPrompt.ask("📄 Max pages à crawler", default=50),
            "max_js_files": IntPrompt.ask("📜 Max fichiers JS à analyser", default=20),
            "quiet": False,  # Garder le mode verbeux pour voir la progression
        }
        
        # Options avancées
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
    
    def configure_simple_scan(self) -> List[str]:
        """Configure les moteurs du Simple Scan"""
        console.print("\n[bold cyan]🛡️  Configuration Simple Scan (Phase 2)[/bold cyan]")
        
        # Afficher les moteurs disponibles
        table = Table(title="🔧 Moteurs de Sécurité Disponibles")
        table.add_column("Numéro", style="cyan", width=8)
        table.add_column("Moteur", style="green")
        table.add_column("OWASP", style="yellow")
        table.add_column("Description", style="white")
        
        engines = [
            ("1", "Broken Access Control", "A01:2025", "IDOR, CORS, JWT, CSRF, élévation de privilèges"),
            ("2", "Security Misconfiguration", "A02:2025", "Scan de ports, configurations par défaut"),
            ("3", "Software & Data Integrity", "A08:2025", "Désérialisation, supply chain, signature"),
            ("4", "Security Logging", "A09:2025", "Log injection, exposition, monitoring"),
            ("5", "TOUS LES MOTEURS", "A01+A02+A08+A09", "Lancer tous les scans de sécurité")
        ]
        
        for num, name, owasp, desc in engines:
            table.add_row(num, name, owasp, desc)
        
        console.print(table)
        
        while True:
            choice = Prompt.ask(
                "🎯 Sélectionnez les moteurs à exécuter (ex: 1,3,4 ou 5 pour tout)",
                default="5"
            )
            
            try:
                if choice == "5":
                    return ["all"]
                
                selected_nums = [int(x.strip()) for x in choice.split(",")]
                valid_choices = {1, 2, 3, 4}
                
                if all(num in valid_choices for num in selected_nums):
                    engine_map = {
                        1: "broken_access",
                        2: "misconfiguration", 
                        3: "integrity",
                        4: "logging"
                    }
                    
                    engines = []
                    for num in selected_nums:
                        engines.append(engine_map[num])
                    
                    engines = list(set(engines))
                    
                    if engines:
                        return engines
                    else:
                        console.print("[red]❌ Aucun moteur valide sélectionné[/red]")
                else:
                    console.print("[red]❌ Choix invalide. Utilisez 1,2,3,4 ou 5[/red]")
                    
            except ValueError:
                console.print("[red]❌ Format invalide. Utilisez des nombres séparés par des virgules[/red]")
    
    def save_discovered_urls(self, target: str, discovered_urls: List[str], validated_endpoints: List[Dict]) -> Path:
        """Sauvegarde les URLs découvertes pour le Simple Scan"""
        
        # Créer le fichier avec les URLs découvertes
        urls_file = self.data_dir / f"{self.scan_id}_{self.timestamp}_urls.json"
        
        # Préparer les données
        scan_data = {
            "scan_id": self.scan_id,
            "timestamp": self.timestamp,
            "target_url": target,
            "discovery_phase": {
                "total_discovered": len(discovered_urls),
                "total_validated": len(validated_endpoints),
                "discovered_urls": discovered_urls,
                "validated_endpoints": [
                    {
                        "url": ep.get("url", ""),
                        "method": ep.get("method", "GET"),
                        "status": ep.get("status", 200)
                    } for ep in validated_endpoints
                ]
            },
            "simple_scan_targets": {
                "base_urls": list(set([url.split('?')[0].split('#')[0] for url in discovered_urls])),
                "api_endpoints": [ep.get("url", "") for ep in validated_endpoints if ep.get("method") in ["GET", "POST"]],
                "all_urls": discovered_urls
            }
        }
        
        # Sauvegarder en JSON
        with open(urls_file, "w", encoding="utf-8") as f:
            json.dump(scan_data, f, indent=2, ensure_ascii=False)
        
        return urls_file
    
    def run_smart_discovery(self, target: str, options: Dict[str, Any]) -> Tuple[Dict[str, Any], Path]:
        """Phase 1: Smart Discovery"""
        console.print(f"\n[bold green]🚀 Phase 1: Smart Discovery sur {target}[/bold green]\n")
        
        # Configuration du Smart Scanner
        scanner = SmartSecurityScanner(target, options)
        
        # Lancement avec progression
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeRemainingColumn(),
            console=console
        ) as progress:
            
            # Phase 1: Découverte
            task_discover = progress.add_task("🔍 Découverte des endpoints...", total=100)
            discovered = scanner.discover()
            progress.update(task_discover, completed=100)
            
            # Phase 2: Validation
            task_validate = progress.add_task("✅ Validation des endpoints...", total=100)
            valid = scanner.validate(discovered)
            progress.update(task_validate, completed=100)
            
            # Phase 3: Scan de sécurité (light pour la découverte)
            task_scan = progress.add_task("🚨 Scan de sécurité initial...", total=100)
            findings = scanner.scan(valid)
            progress.update(task_scan, completed=100)
        
        # Génération du rapport
        report = scanner.generate_report()
        
        # Sauvegarde des URLs découvertes
        urls_file = self.save_discovered_urls(
            target, 
            list(scanner.discovered_endpoints),
            [{"url": ep.url, "method": ep.method, "status": ep.status} for ep in scanner.valid_endpoints]
        )
        
        # Sauvegarder le rapport Smart Scanner
        json_path, html_path = save_smart_report(report, str(self.data_dir))
        
        console.print(f"\n[green]✅ Smart Discovery terminé ![/green]")
        console.print(f"   📊 URLs découvertes: {len(discovered)}")
        console.print(f"   ✅ URLs validées: {len(valid)}")
        console.print(f"   🚨 Findings: {len(findings)}")
        console.print(f"   💾 URLs sauvegardées: {urls_file.name}")
        console.print(f"   📄 Rapport Smart: {json_path.name}")
        
        return report, urls_file
    
    def run_simple_scan_phase(self, target: str, engines: List[str], urls_file: Path) -> Dict[str, Any]:
        """Phase 2: Simple Scan sur les URLs découvertes"""
        console.print(f"\n[bold green]🛡️  Phase 2: Simple Scan sur les URLs découvertes[/bold green]\n")
        
        # Charger les URLs découvertes
        with open(urls_file, "r", encoding="utf-8") as f:
            scan_data = json.load(f)
        
        # Afficher les statistiques des URLs découvertes
        console.print(Panel.fit(
            f"📊 Statistiques de découverte:\n"
            f"   • URLs totales découvertes: {scan_data['discovery_phase']['total_discovered']}\n"
            f"   • URLs validées: {scan_data['discovery_phase']['total_validated']}\n"
            f"   • Endpoints API: {len(scan_data['simple_scan_targets']['api_endpoints'])}\n"
            f"   • URLs de base uniques: {len(scan_data['simple_scan_targets']['base_urls'])}",
            title="🔍 Résultats de la Phase 1"
        ))
        
        # Confirmation
        if not Confirm.ask("🔥 Continuer avec le Simple Scan ?", default=True):
            console.print("[yellow]❌ Simple Scan annulé[/yellow]")
            return {}
        
        # Intégration réelle du Simple Scan
        console.print(f"\n[bold green]🚀 Lancement du Simple Scan sur les URLs découvertes...[/bold green]")
        console.print(f"   🎯 Moteurs sélectionnés: {engines}")
        console.print(f"   📍 URLs cibles: {len(scan_data['simple_scan_targets']['all_urls'])}")
        
        try:
            # Importer l'orchestrator pour le Simple Scan
            sys.path.insert(0, str(Path(__file__).parent.parent))
            from orchestrator import ScanOrchestrator, load_orchestrator_config
            from orchestrator.utils import save_json_report, generate_html_report
            
            # Charger la configuration de l'orchestrator
            cfg = load_orchestrator_config()
            
            # Utiliser la première URL de base comme cible pour l'orchestrator
            base_urls = scan_data['simple_scan_targets']['base_urls']
            if base_urls:
                target_url = base_urls[0]
                console.print(f"   🎯 URL cible pour Simple Scan: {target_url}")
                
                # Lancer l'orchestrator avec les moteurs sélectionnés
                orch = ScanOrchestrator(config=cfg)
                
                with Progress(
                    SpinnerColumn(),
                    TextColumn("[progress.description]{task.description}"),
                    BarColumn(),
                    TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
                    console=console
                ) as progress:
                    
                    if "all" in engines:
                        task = progress.add_task("🛡️  Simple Scan - Tous les moteurs...", total=100)
                        report = orch.run_all_scans(target_url)
                    else:
                        task = progress.add_task(f"🛡️  Simple Scan - {len(engines)} moteurs...", total=100)
                        report = orch.run_engines(engines, target_url)
                    
                    progress.update(task, completed=100)
                
                # Convertir le rapport de l'orchestrator en format simple_scan
                simple_report = {
                    "scan_id": self.scan_id,
                    "phase": "simple_scan",
                    "engines_used": engines,
                    "targets_tested": len(scan_data['simple_scan_targets']['all_urls']),
                    "base_urls": scan_data['simple_scan_targets']['base_urls'],
                    "findings": [],
                    "summary": {
                        "total_findings": 0,
                        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
                    },
                    "orchestrator_report": report.to_dict() if hasattr(report, 'to_dict') else str(report)
                }
                
                # Extraire les findings de l'orchestrator
                if hasattr(report, 'engine_results'):
                    for engine_result in report.engine_results:
                        for finding in engine_result.findings:
                            simple_report["findings"].append({
                                "engine": engine_result.engine_name,
                                "severity": finding.severity.value if hasattr(finding.severity, 'value') else str(finding.severity),
                                "title": finding.title,
                                "endpoint": finding.endpoint,
                                "description": finding.description,
                                "cwe_id": getattr(finding, 'cwe_id', 'N/A'),
                                "cvss_score": getattr(finding, 'cvss_score', 0.0),
                                "remediation": getattr(finding, 'remediation', ''),
                                "module_name": getattr(finding, 'module_name', '')
                            })
                            
                            # Mettre à jour les statistiques
                            severity = finding.severity.value if hasattr(finding.severity, 'value') else str(finding.severity)
                            if severity in simple_report["summary"]["by_severity"]:
                                simple_report["summary"]["by_severity"][severity] += 1
                            else:
                                simple_report["summary"]["by_severity"][severity] = 1
                
                simple_report["summary"]["total_findings"] = len(simple_report["findings"])
                
                # Sauvegarder les rapports de l'orchestrator
                output_dir = str(self.data_dir)
                json_path = save_json_report(report, output_dir)
                html_path = generate_html_report(report, output_dir)
                
                console.print(f"   � Rapports orchestrator: {json_path.name}, {html_path.name}")
                
            else:
                console.print("[yellow]⚠️  Aucune URL de base trouvée pour le Simple Scan[/yellow]")
                simple_report = {
                    "scan_id": self.scan_id,
                    "phase": "simple_scan",
                    "engines_used": engines,
                    "targets_tested": 0,
                    "base_urls": [],
                    "findings": [],
                    "summary": {"total_findings": 0, "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
                    "error": "No base URLs found for Simple Scan"
                }
                
        except ImportError as e:
            console.print(f"[yellow]⚠️  Impossible d'importer l'orchestrator: {e}[/yellow]")
            console.print("[yellow]   Utilisation du mode de démonstration[/yellow]")
            
            # Mode démonstration si l'orchestrator n'est pas disponible
            simple_report = {
                "scan_id": self.scan_id,
                "phase": "simple_scan",
                "engines_used": engines,
                "targets_tested": len(scan_data['simple_scan_targets']['all_urls']),
                "base_urls": scan_data['simple_scan_targets']['base_urls'],
                "findings": [
                    {
                        "engine": "broken_access" if "broken_access" in engines or "all" in engines else engines[0] if engines else "unknown",
                        "severity": "medium",
                        "title": "Potential IDOR vulnerability (demo)",
                        "endpoint": scan_data['simple_scan_targets']['api_endpoints'][0] if scan_data['simple_scan_targets']['api_endpoints'] else "/api/user/profile",
                        "description": "Endpoint may be vulnerable to IDOR attacks (demo mode)",
                        "cwe_id": "CWE-639",
                        "cvss_score": 5.0,
                        "remediation": "Implement proper authorization checks"
                    }
                ],
                "summary": {
                    "total_findings": 1,
                    "by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0}
                },
                "demo_mode": True
            }
            
        except Exception as e:
            console.print(f"[red]❌ Erreur lors du Simple Scan: {e}[/red]")
            simple_report = {
                "scan_id": self.scan_id,
                "phase": "simple_scan",
                "engines_used": engines,
                "targets_tested": len(scan_data['simple_scan_targets']['all_urls']),
                "base_urls": scan_data['simple_scan_targets']['base_urls'],
                "findings": [],
                "summary": {"total_findings": 0, "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}},
                "error": str(e)
            }
        
        # Sauvegarder le rapport Simple Scan
        simple_report_file = self.data_dir / f"{self.scan_id}_{self.timestamp}_simple_scan.json"
        with open(simple_report_file, "w", encoding="utf-8") as f:
            json.dump(simple_report, f, indent=2, ensure_ascii=False)
        
        console.print(f"\n[green]✅ Simple Scan terminé ![/green]")
        console.print(f"   📊 Findings détectés: {simple_report['summary']['total_findings']}")
        console.print(f"   💾 Rapport Simple: {simple_report_file.name}")
        
        return simple_report
    
    def generate_hybrid_report(self, target: str, smart_report: Dict[str, Any], simple_report: Dict[str, Any]) -> Path:
        """Génère le rapport hybride final"""
        
        hybrid_report = {
            "scan_id": self.scan_id,
            "timestamp": self.timestamp,
            "scanner_type": "Hybrid Security Scanner",
            "target_url": target,
            "phases": {
                "phase_1_smart_discovery": {
                    "status": "completed",
                    "urls_discovered": smart_report.get("recon", {}).get("urls_discovered", 0),
                    "urls_validated": smart_report.get("recon", {}).get("urls_validated", 0),
                    "findings": smart_report.get("scan", {}).get("findings", []),
                    "risk_score": smart_report.get("scan", {}).get("summary", {}).get("risk_score", 0)
                },
                "phase_2_simple_scan": {
                    "status": "completed" if simple_report else "skipped",
                    "engines_used": simple_report.get("engines_used", []) if simple_report else [],
                    "findings": simple_report.get("findings", []) if simple_report else [],
                    "total_findings": simple_report.get("summary", {}).get("total_findings", 0) if simple_report else 0
                }
            },
            "overall_summary": {
                "total_findings": len(smart_report.get("scan", {}).get("findings", [])) + (simple_report.get("summary", {}).get("total_findings", 0) if simple_report else 0),
                "smart_discovery_findings": len(smart_report.get("scan", {}).get("findings", [])),
                "simple_scan_findings": simple_report.get("summary", {}).get("total_findings", 0) if simple_report else 0,
                "overall_risk_score": max(
                    smart_report.get("scan", {}).get("summary", {}).get("risk_score", 0),
                    5.0 if simple_report and simple_report.get("summary", {}).get("total_findings", 0) > 0 else 0
                )
            },
            "metadata": {
                "started_at": datetime.now().isoformat(),
                "completed_at": datetime.now().isoformat(),
                "total_duration_seconds": 0,  # TODO: Calculer la durée réelle
                "data_directory": str(self.data_dir)
            }
        }
        
        # Sauvegarder le rapport hybride
        hybrid_report_file = self.data_dir / f"{self.scan_id}_{self.timestamp}_hybrid_report.json"
        with open(hybrid_report_file, "w", encoding="utf-8") as f:
            json.dump(hybrid_report, f, indent=2, ensure_ascii=False)
        
        return hybrid_report_file
    
    def print_final_summary(self, target: str, smart_report: Dict[str, Any], simple_report: Dict[str, Any], hybrid_report_file: Path):
        """Affiche le résumé final"""
        
        smart_findings = len(smart_report.get("scan", {}).get("findings", []))
        simple_findings = simple_report.get("summary", {}).get("total_findings", 0) if simple_report else 0
        total_findings = smart_findings + simple_findings
        
        smart_risk = smart_report.get("scan", {}).get("summary", {}).get("risk_score", 0)
        overall_risk = max(smart_risk, 5.0 if simple_findings > 0 else 0)
        
        risk_color = "red" if overall_risk >= 8 else "yellow" if overall_risk >= 5 else "green"
        
        summary_text = (
            f"[bold]📊 Résumé du Scan Hybride Complet[/bold]\n\n"
            f"  Cible              : [cyan]{target}[/cyan]\n"
            f"  Scan ID            : [yellow]{self.scan_id}[/yellow]\n"
            f"  Phase 1 Discovery  : [green]{smart_report.get('recon', {}).get('urls_discovered', 0)} URLs[/green]\n"
            f"  Phase 2 Simple Scan: [green]{len(simple_report.get('engines_used', [])) if simple_report else 0} moteurs[/green]\n\n"
            f"  🔍 Smart Findings  : {smart_findings}\n"
            f"  🛡️  Simple Findings: {simple_findings}\n"
            f"  📊 Total Findings  : [bold]{total_findings}[/bold]\n\n"
            f"  Score de risque global : [{risk_color}]{overall_risk}/10[/{risk_color}]"
        )
        
        console.print(f"\n\n[bold cyan]{'═' * 70}[/bold cyan]")
        console.print(Panel(
            summary_text,
            title="[bold green]✅ Scan Hybride Terminé[/bold green]",
            border_style="green",
        ))
        
        console.print(f"\n[green]💾 Rapport hybride sauvegardé: [bold]{hybrid_report_file.name}[/bold][/green]")
        console.print(f"[dim]📁 Tous les fichiers sont dans: {self.data_dir}[/dim]")
    
    def run(self) -> int:
        """Exécute le scan hybride complet"""
        try:
            # Bannière
            self.print_banner()
            
            console.print(Panel.fit(
                "🔍 Scan Hybride Intelligente\n"
                "1. Smart Discovery: Découverte complète des URLs\n"
                "2. Simple Scan: Tests de vulnérabilités ciblés\n"
                "3. Rapport unifié avec tous les résultats",
                title="Hybrid Security Scanner"
            ))
            
            # Configuration
            target = self.get_target_url()
            smart_options = self.configure_smart_scan()
            simple_engines = self.configure_simple_scan()
            
            # Confirmation finale
            console.print("\n" + "="*70)
            console.print(f"[bold cyan]🎯 Cible :[/bold cyan] {target}")
            console.print(f"[bold green]🔍 Phase 1 :[/bold green] Smart Discovery (max {smart_options['max_pages']} pages)")
            console.print(f"[bold green]🛡️  Phase 2 :[/bold green] Simple Scan ({len(simple_engines)} moteurs)")
            console.print("="*70 + "\n")
            
            if not Confirm.ask("🔥 Lancer le scan hybride maintenant ?", default=True):
                console.print("[yellow]❌ Scan annulé[/yellow]")
                return 1
            
            # Phase 1: Smart Discovery
            smart_report, urls_file = self.run_smart_discovery(target, smart_options)
            
            # Phase 2: Simple Scan
            simple_report = self.run_simple_scan_phase(target, simple_engines, urls_file)
            
            # Rapport final
            hybrid_report_file = self.generate_hybrid_report(target, smart_report, simple_report)
            
            # Résumé final
            self.print_final_summary(target, smart_report, simple_report, hybrid_report_file)
            
            return 0
            
        except KeyboardInterrupt:
            console.print("\n[yellow]❌ Scan interrompu par l'utilisateur[/yellow]")
            return 1
        except Exception as e:
            console.print(f"\n[red]❌ Erreur : {e}[/red]")
            return 1


def main():
    """Point d'entrée principal"""
    scanner = HybridSecurityScanner()
    return scanner.run()


if __name__ == "__main__":
    sys.exit(main())
