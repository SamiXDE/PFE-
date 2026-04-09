#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║   LOGGING-LAB ENGINE — Interface CLI avec URL Discovery Intégrée    ║
║          A09:2025 Security Logging & Alerting Failures — PFE     ║
║          Usage: enhanced_cli.py                                   ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import json
import os
import sys
import time
import uuid
import datetime
import re
from pathlib import Path
from typing import Optional

# ─── Assurer que le dossier engine/ est dans le path ──────────────
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent / "url-discovery-tool"))

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn
from rich.live import Live
from rich.text import Text
from rich.tree import Tree
from rich import box
from rich.prompt import Prompt, Confirm
from rich.layout import Layout
from rich.align import Align

from core.config_loader import load_config, EngineConfig
from core.logger import setup_logging, get_logger
from core.result_models import ScanResult, ModuleResult, ScanStatus, Severity
from modules import MODULE_REGISTRY, MODULE_META

# Importer l'outil de découverte d'URLs
try:
    from url_discovery import URLDiscovery, SiteProfile, DiscoveredEndpoint
    URL_DISCOVERY_AVAILABLE = True
except ImportError as e:
    console = Console()
    console.print(f"[yellow]⚠️ URL Discovery non disponible: {e}[/yellow]")
    URL_DISCOVERY_AVAILABLE = False

console = Console()

class EnhancedCLI:
    def __init__(self):
        self.config = None
        self.logger = None
        self.target_url = None
        self.selected_modules = []
        self.site_profile = None
        self.discovered_endpoints = []
        
    def display_banner(self):
        """Affiche la bannière d'accueil"""
        banner = """
[bold blue]╔══════════════════════════════════════════════════════════════════╗[/bold blue]
[bold blue]║   LOGGING-LAB ENGINE — Interface CLI avec URL Discovery Intégrée    ║[/bold blue]
[bold blue]║          A09:2025 Security Logging & Alerting Failures — PFE     ║[/bold blue]
[bold blue]╚══════════════════════════════════════════════════════════════════╝[/bold blue]

[bold green]🚀 Interface CLI avancée avec découverte automatique d'endpoints![/bold green]

Fonctionnalités intégrées :
• 🔍 [cyan]URL Discovery[/cyan] - Découverte automatique des endpoints
• 📝 [cyan]Analyse de formulaires[/cyan] - Détection automatique des champs de login
• 🏗️ [cyan]Détection de stack[/cyan] - PHP/XAMPP/Laravel/Node.js
• 🎯 [cyan]Scan ciblé[/cyan] - Modules optimisés selon la technologie
• 📊 [cyan]Rapports détaillés[/cyan] - JSON + configurations générées
"""
        console.print(Panel(banner, box=box.ROUNDED, border_style="blue"))
        
    def get_target_url(self):
        """Demande l'URL du site à tester"""
        console.print("\n[bold yellow]🎯 Configuration du scan[/bold yellow]")
        
        while True:
            url = Prompt.ask(
                "[cyan]Entrez l'URL du site à tester[/cyan]",
                default="http://localhost/login"
            )
            
            # Validation basique de l'URL
            if url.startswith(('http://', 'https://')):
                self.target_url = url
                console.print(f"[green]✅ URL cible définie: {url}[/green]")
                break
            else:
                console.print("[red]❌ L'URL doit commencer par http:// ou https://[/red]")
                
    def run_url_discovery(self):
        """Exécute la découverte d'URLs si disponible"""
        if not URL_DISCOVERY_AVAILABLE:
            console.print("[yellow]⚠️ URL Discovery non disponible, passage en mode manuel[/yellow]")
            return
            
        console.print("\n[bold blue]🔍 Lancement de la découverte d'endpoints...[/bold blue]")
        
        try:
            discovery = URLDiscovery(self.target_url)
            self.site_profile = discovery.discover()
            
            if self.site_profile:
                self.discovered_endpoints = self.site_profile.endpoints
                
                console.print(f"[green]✅ Découverte terminée: {len(self.discovered_endpoints)} endpoints trouvés[/green]")
                
                # Afficher le résumé de la découverte
                self.show_discovery_summary()
                
                # Générer les configurations
                self.generate_configs()
            else:
                console.print("[yellow]⚠️ Échec de la découverte, utilisation des paramètres par défaut[/yellow]")
                
        except SystemExit as e:
            console.print("[yellow]⚠️ Site inaccessible, passage en mode manuel[/yellow]")
            console.print("[dim]💡 Utilisation du mode manuel - vous pouvez toujours exécuter les modules[/dim]")
            
            # Créer un profil minimal pour continuer
            self.site_profile = None
            self.discovered_endpoints = []
            
        except Exception as e:
            console.print(f"[yellow]⚠️ Erreur lors de la découverte: {e}[/yellow]")
            console.print("[dim]💡 Utilisation du mode manuel - vous pouvez toujours exécuter les modules[/dim]")
            
            # Créer un profil minimal pour continuer
            self.site_profile = None
            self.discovered_endpoints = []
            
    def show_discovery_summary(self):
        """Affiche le résumé de la découverte"""
        if not self.site_profile:
            return
            
        console.print("\n[bold yellow]📋 Résumé de la découverte[/bold yellow]")
        
        table = Table(box=box.ROUNDED)
        table.add_column("Propriété", style="cyan")
        table.add_column("Valeur", style="white")
        
        table.add_row("URL de base", self.site_profile.base_url)
        table.add_row("Technologies", ", ".join(self.site_profile.tech_stack))
        table.add_row("Serveur", self.site_profile.server)
        table.add_row("Framework", self.site_profile.framework)
        table.add_row("Type PHP", "Oui" if self.site_profile.is_php else "Non")
        table.add_row("API REST", "Oui" if self.site_profile.is_api_rest else "Non")
        table.add_row("Page login", "Oui" if self.site_profile.has_login else "Non")
        
        if self.site_profile.has_login:
            table.add_row("Chemin login", self.site_profile.login_path)
            if self.site_profile.login_fields:
                fields = ", ".join([f"{k}: {v}" for k, v in self.site_profile.login_fields.items()])
                table.add_row("Champs login", fields)
                
        table.add_row("Endpoints trouvés", str(len(self.discovered_endpoints)))
        
        console.print(table)
        
        # Afficher quelques exemples d'endpoints
        if self.discovered_endpoints:
            console.print("\n[dim]Exemples d'endpoints découverts:[/dim]")
            for i, endpoint in enumerate(self.discovered_endpoints[:10]):
                method_color = {
                    "GET": "green",
                    "POST": "orange3",
                    "PUT": "blue",
                    "DELETE": "red"
                }.get(endpoint.method, "white")
                
                console.print(f"  • [{method_color}]{endpoint.method}[/{method_color}] {endpoint.path}")
                
            if len(self.discovered_endpoints) > 10:
                console.print(f"  ... et {len(self.discovered_endpoints) - 10} autres")
                
    def generate_configs(self):
        """Génère les fichiers de configuration basés sur la découverte"""
        if not self.site_profile:
            return
            
        console.print("\n[bold blue]⚙️ Génération des configurations...[/bold blue]")
        
        # Créer le dossier de configurations
        config_dir = Path("generated-configs")
        config_dir.mkdir(exist_ok=True)
        
        # Configuration pour logging-lab
        logging_config = {
            "target": {
                "base_url": self.site_profile.base_url,
                "timeout": 15,
                "max_retries": 3,
                "verify_ssl": False
            },
            "scan": {
                "delay_between_requests": 0.2,
                "max_concurrent": 3,
                "user_agent": "Logging-Lab-Scanner/1.0 (Academic Research)"
            },
            "modules": {
                "log_injection": {
                    "enabled": True,
                    "endpoints": [ep.path for ep in self.discovered_endpoints if ep.method in ["GET", "POST"]]
                },
                "sensitive_data": {
                    "enabled": True,
                    "login_endpoints": [self.site_profile.login_path] if self.site_profile.has_login else []
                },
                "insufficient_logging": {
                    "enabled": True,
                    "admin_endpoints": self.site_profile.admin_paths
                }
            }
        }
        
        # Sauvegarder la configuration
        config_file = config_dir / "logging-lab-config.yaml"
        import yaml
        with open(config_file, 'w') as f:
            yaml.dump(logging_config, f, default_flow_style=False)
            
        console.print(f"[green]✅ Configuration générée: {config_file}[/green]")
        
        # Sauvegarder le rapport de découverte
        report_file = config_dir / "discovery-report.json"
        report_data = {
            "scan_time": datetime.datetime.now().isoformat(),
            "target_url": self.target_url,
            "site_profile": {
                "base_url": self.site_profile.base_url,
                "tech_stack": self.site_profile.tech_stack,
                "server": self.site_profile.server,
                "framework": self.site_profile.framework,
                "is_php": self.site_profile.is_php,
                "has_login": self.site_profile.has_login,
                "login_path": self.site_profile.login_path,
                "login_fields": self.site_profile.login_fields
            },
            "endpoints": [
                {
                    "path": ep.path,
                    "method": ep.method,
                    "source": ep.source,
                    "confidence": getattr(ep, 'confidence', 1.0)  # Valeur par défaut si l'attribut n'existe pas
                } for ep in self.discovered_endpoints
            ]
        }
        
        with open(report_file, 'w') as f:
            json.dump(report_data, f, indent=2)
            
        console.print(f"[green]✅ Rapport de découverte: {report_file}[/green]")
        
    def show_available_modules(self):
        """Affiche les modules disponibles avec recommandations basées sur la découverte"""
        console.print("\n[bold yellow]📦 Modules de scan disponibles[/bold yellow]")
        
        table = Table(title="Modules de détection", box=box.ROUNDED)
        table.add_column("Module", style="cyan", no_wrap=True)
        table.add_column("Description", style="white")
        table.add_column("Sévérité", style="yellow")
        table.add_column("Recommandé", style="green")
        
        for name, meta in MODULE_META.items():
            severity_color = {
                "critical": "red",
                "high": "orange3", 
                "medium": "yellow",
                "low": "green"
            }.get(meta.get("severity", "medium").lower(), "white")
            
            # Recommandations basées sur la découverte
            recommended = self.get_module_recommendation(name)
            rec_indicator = "✅" if recommended else "⚪"
            
            table.add_row(
                name,
                meta["description"][:80] + "..." if len(meta["description"]) > 80 else meta["description"],
                f"[{severity_color}]{meta.get('severity', 'medium')}[/{severity_color}]",
                rec_indicator
            )
            
        console.print(table)
        
        if self.site_profile:
            console.print("\n[dim]💡 Les modules marqués ✅ sont recommandés basés sur l'analyse du site[/dim]")
            
    def get_module_recommendation(self, module_name):
        """Détermine si un module est recommandé basé sur la découverte"""
        if not self.site_profile:
            return False
            
        recommendations = {
            'log_inject': self.site_profile.is_php or len(self.discovered_endpoints) > 5,
            'sensitive': self.site_profile.has_login,
            'insufficient': self.site_profile.is_php or len(self.site_profile.admin_paths) > 0,
            'alerting': self.site_profile.has_login,
            'audit_trail': self.site_profile.is_php,
            'log_exposure': self.site_profile.is_php
        }
        
        return recommendations.get(module_name, False)
        
    def select_modules(self):
        """Permet à l'utilisateur de sélectionner les modules"""
        console.print("\n[bold yellow]🔧 Sélection des modules[/bold yellow]")
        
        # Options de sélection
        console.print("[dim]Options disponibles:[/dim]")
        console.print("  • [green]recommended[/green] - Modules recommandés basés sur la découverte")
        console.print("  • [green]all[/green] - Exécuter tous les modules")
        console.print("  • [green]quick[/green] - Modules rapides seulement")
        console.print("  • [green]custom[/green] - Sélection personnalisée")
        
        choice = Prompt.ask(
            "[cyan]Choisissez une option[/cyan]",
            choices=["recommended", "all", "quick", "custom"],
            default="recommended"
        )
        
        if choice == "recommended":
            # Modules recommandés basés sur la découverte
            self.selected_modules = [name for name in MODULE_REGISTRY.keys() 
                                   if self.get_module_recommendation(name)]
            console.print(f"[green]✅ {len(self.selected_modules)} modules recommandés sélectionnés[/green]")
            
        elif choice == "all":
            self.selected_modules = list(MODULE_REGISTRY.keys())
            console.print(f"[green]✅ Tous les {len(self.selected_modules)} modules sélectionnés[/green]")
            
        elif choice == "quick":
            # Modules rapides (moins de temps)
            quick_modules = [name for name, meta in MODULE_META.items() 
                           if meta.get("severity", "medium").lower() in ['high', 'critical']]
            self.selected_modules = quick_modules
            console.print(f"[green]✅ {len(self.selected_modules)} modules rapides sélectionnés[/green]")
            
        elif choice == "custom":
            self.custom_module_selection()
            
    def custom_module_selection(self):
        """Sélection personnalisée des modules"""
        console.print("\n[dim]Entrez les noms des modules séparés par des espaces:[/dim]")
        console.print("[dim]Exemple: log_inject sensitive insufficient[/dim]")
        
        while True:
            modules_input = Prompt.ask("[cyan]Modules à exécuter[/cyan]")
            module_names = modules_input.split()
            
            valid_modules = []
            invalid_modules = []
            
            for name in module_names:
                if name in MODULE_REGISTRY:
                    valid_modules.append(name)
                else:
                    invalid_modules.append(name)
                    
            if invalid_modules:
                console.print(f"[red]❌ Modules invalides: {', '.join(invalid_modules)}[/red]")
                console.print("[dim]Modules disponibles:[/dim]")
                for name in MODULE_REGISTRY.keys():
                    console.print(f"  • {name}")
                continue
                
            if valid_modules:
                self.selected_modules = valid_modules
                console.print(f"[green]✅ {len(self.selected_modules)} modules sélectionnés[/green]")
                break
                
    def show_scan_config(self):
        """Affiche le résumé de la configuration"""
        console.print("\n[bold yellow]📋 Résumé de la configuration[/bold yellow]")
        
        config_table = Table(box=box.ROUNDED)
        config_table.add_column("Paramètre", style="cyan")
        config_table.add_column("Valeur", style="white")
        
        config_table.add_row("URL cible", self.target_url)
        config_table.add_row("Modules sélectionnés", str(len(self.selected_modules)))
        config_table.add_row("Modules", ", ".join(self.selected_modules))
        
        if self.site_profile:
            config_table.add_row("Technologies", ", ".join(self.site_profile.tech_stack))
            config_table.add_row("Endpoints découverts", str(len(self.discovered_endpoints)))
            config_table.add_row("Type PHP", "Oui" if self.site_profile.is_php else "Non")
            
        console.print(config_table)
        
    def confirm_scan(self):
        """Demande confirmation avant de lancer le scan"""
        return Confirm.ask(
            "\n[bold green]🚀 Lancer le scan maintenant?[/bold green]",
            default=True
        )
        
    def run_scan(self):
        """Exécute le scan avec les modules sélectionnés"""
        console.print("\n[bold yellow]🔍 Lancement du scan...[/bold yellow]")
        
        # Initialisation du logger
        self.config = load_config()
        # Mettre à jour l'URL cible dans la configuration
        self.config.target.base_url = self.target_url
        
        # Optimisations basées sur la découverte
        if self.site_profile:
            if self.site_profile.is_php:
                self.config.target.timeout = 15
                self.config.scan.delay_between_requests = 0.2
                console.print("[dim]• Configuration optimisée pour PHP[/dim]")
                
        self.logger = get_logger(__name__)
        
        # Création du résultat de scan
        scan_result = ScanResult(
            scan_id=str(uuid.uuid4()),
            target_url=self.target_url,
            status=ScanStatus.RUNNING
        )
        
        # Progress bar pour le scan
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            
            scan_task = progress.add_task("[cyan]Scan global...", total=len(self.selected_modules))
            
            for module_name in self.selected_modules:
                module_class = MODULE_REGISTRY[module_name]
                module = module_class(self.config, scan_id=scan_result.scan_id)
                
                progress.update(scan_task, description=f"[cyan]Test: {module_name}...")
                
                try:
                    # Exécution du module
                    start_time = time.time()
                    result = module.execute()
                    end_time = time.time()
                    
                    if result:
                        scan_result.modules_run.append(result)
                        
                        # Affichage du résultat
                        status_icon = "🔴" if result.findings else "✅"
                        console.print(f"{status_icon} {module_name}: {len(result.findings)} findings")
                        
                    else:
                        console.print(f"❌ {module_name}: Erreur d'exécution")
                        
                except Exception as e:
                    console.print(f"[yellow]⚠️ {module_name}: Erreur gérée - {str(e)[:100]}[/yellow]")
                    
                progress.advance(scan_task)
                
        # Finalisation
        scan_result.status = ScanStatus.COMPLETED
        scan_result.completed_at = datetime.datetime.now().isoformat()
        
        # Sauvegarde des résultats
        self.save_results(scan_result)
        
        # Affichage du résumé
        self.show_scan_summary(scan_result)
        
    def save_results(self, scan_result):
        """Sauvegarde les résultats du scan"""
        results_dir = Path("results")
        results_dir.mkdir(exist_ok=True)
        
        filename = f"enhanced_scan_{scan_result.scan_id[:8]}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = results_dir / filename
        
        # Créer les données de résultat
        result_data = {
            "scan_info": {
                "scan_id": scan_result.scan_id,
                "target_url": scan_result.target_url,
                "status": scan_result.status.value,
                "started_at": scan_result.started_at,
                "completed_at": scan_result.completed_at
            },
            "discovery_info": None,
            "modules": []
        }
        
        # Ajouter les infos de découverte si disponibles
        if self.site_profile:
            result_data["discovery_info"] = {
                "tech_stack": self.site_profile.tech_stack,
                "server": self.site_profile.server,
                "framework": self.site_profile.framework,
                "is_php": self.site_profile.is_php,
                "has_login": self.site_profile.has_login,
                "login_path": self.site_profile.login_path,
                "endpoints_count": len(self.discovered_endpoints)
            }
        
        # Ajouter les résultats des modules
        for module in scan_result.modules_run:
            module_data = {
                "module_name": module.module_name,
                "status": module.status.value,
                "findings_count": len(module.findings),
                "duration_ms": module.duration_ms,
                "findings": [
                    {
                        "severity": finding.severity.value,
                        "title": finding.title,
                        "description": finding.description,
                        "endpoint": finding.endpoint,
                        "method": finding.method
                    } for finding in module.findings
                ]
            }
            result_data["modules"].append(module_data)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(result_data, f, indent=2, ensure_ascii=False)
            
        console.print(f"[green]💾 Résultats sauvegardés: {filepath}[/green]")
        
    def show_scan_summary(self, scan_result):
        """Affiche le résumé des résultats"""
        console.print("\n[bold yellow]📊 Résultats du scan[/bold yellow]")
        
        total_findings = sum(len(module.findings) for module in scan_result.modules_run)
        
        # Tableau résumé
        summary_table = Table(title="Résumé du scan", box=box.ROUNDED)
        summary_table.add_column("Métrique", style="cyan")
        summary_table.add_column("Valeur", style="white")
        
        summary_table.add_row("Scan ID", scan_result.scan_id[:8] + "...")
        summary_table.add_row("URL cible", scan_result.target_url)
        summary_table.add_row("Modules exécutés", str(len(scan_result.modules_run)))
        summary_table.add_row("Total findings", str(total_findings))
        summary_table.add_row("Durée", f"{scan_result.completed_at}")
        
        if self.site_profile:
            summary_table.add_row("Technologies", ", ".join(self.site_profile.tech_stack))
            summary_table.add_row("Endpoints découverts", str(len(self.discovered_endpoints)))
            
        console.print(summary_table)
        
        # Détails par module
        if total_findings > 0:
            console.print("\n[bold red]🚨 Findings détectés:[/bold red]")
            
            for module in scan_result.modules_run:
                if module.findings:
                    console.print(f"\n[orange3]▶ {module.module_name} ({len(module.findings)} findings)[/orange3]")
                    
                    for finding in module.findings[:5]:  # Limiter à 5 findings par module
                        severity_color = {
                            "critical": "red",
                            "high": "orange3",
                            "medium": "yellow", 
                            "low": "green"
                        }.get(finding.severity.lower(), "white")
                        
                        console.print(f"  • [{severity_color}]●[/{severity_color}] {finding.title}")
                        
                    if len(module.findings) > 5:
                        console.print(f"  ... et {len(module.findings) - 5} autres")
        else:
            console.print("\n[green]✅ Aucune vulnérabilité détectée![/green]")
            
        # Informations sur les configurations générées
        if self.site_profile:
            console.print("\n[dim]💡 Configurations générées dans 'generated-configs/':[/dim]")
            console.print("  • logging-lab-config.yaml - Configuration optimisée")
            console.print("  • discovery-report.json - Rapport de découverte")
                
    def run(self):
        """Point d'entrée principal"""
        try:
            self.display_banner()
            self.get_target_url()
            self.run_url_discovery()
            self.show_available_modules()
            self.select_modules()
            self.show_scan_config()
            
            if self.confirm_scan():
                self.run_scan()
            else:
                console.print("[yellow]👋 Scan annulé. Au revoir![/yellow]")
                
        except KeyboardInterrupt:
            console.print("\n[yellow]👋 Interruption par l'utilisateur. Au revoir![/yellow]")
        except Exception as e:
            console.print(f"[red]❌ Erreur: {str(e)}[/red]")

def main():
    """Point d'entrée du script"""
    cli = EnhancedCLI()
    cli.run()

if __name__ == "__main__":
    main()
