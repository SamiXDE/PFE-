#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║      LOGGING-LAB ENGINE — Interface CLI Améliorée pour PHP/XAMPP    ║
║          A09:2025 Security Logging & Alerting Failures — PFE     ║
║          Usage: php_cli.py                                        ║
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

console = Console()

class PHPXAMPPCLI:
    def __init__(self):
        self.config = None
        self.logger = None
        self.target_url = None
        self.selected_modules = []
        self.is_php_site = False
        self.login_form_data = {}
        
    def display_banner(self):
        """Affiche la bannière d'accueil"""
        banner = """
[bold blue]╔══════════════════════════════════════════════════════════════════╗[/bold blue]
[bold blue]║      LOGGING-LAB ENGINE — Interface CLI Améliorée pour PHP/XAMPP    ║[/bold blue]
[bold blue]║          A09:2025 Security Logging & Alerting Failures — PFE     ║[/bold blue]
[bold blue]╚══════════════════════════════════════════════════════════════════╝[/bold blue]

[bold green]Bienvenue dans l'interface CLI optimisée pour serveurs PHP/XAMPP![/bold green]

Cette version est spécialement conçue pour:
• Détecter automatiquement les sites PHP/XAMPP
• Analyser les formulaires de login PHP
• Tester les vulnérabilités spécifiques aux applications PHP
• Gérer les erreurs courantes des serveurs XAMPP
"""
        console.print(Panel(banner, box=box.ROUNDED, border_style="blue"))
        
    def get_target_url(self):
        """Demande l'URL du site à tester avec détection PHP/XAMPP"""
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
                
                # Détection automatique PHP/XAMPP
                self.detect_php_xampp()
                break
            else:
                console.print("[red]❌ L'URL doit commencer par http:// ou https://[/red]")
                
    def detect_php_xampp(self):
        """Détecte si le site est un serveur PHP/XAMPP"""
        console.print("\n[bold blue]🔍 Détection du type de serveur...[/bold blue]")
        
        try:
            import requests
            response = requests.get(self.target_url, timeout=10, verify=False)
            
            # Indicateurs PHP/XAMPP
            php_indicators = [
                'X-Powered-By: PHP' in str(response.headers),
                '.php' in self.target_url.lower(),
                'xampp' in response.text.lower(),
                'php' in response.text.lower(),
                'login.php' in self.target_url.lower(),
                'index.php' in self.target_url.lower()
            ]
            
            self.is_php_site = any(php_indicators)
            
            if self.is_php_site:
                console.print("[green]✅ Serveur PHP/XAMPP détecté[/green]")
                console.print("[dim]• Configuration optimisée pour les applications PHP[/dim]")
                
                # Analyser le formulaire de login
                self.analyze_login_form(response.text)
            else:
                console.print("[yellow]⚠️ Serveur non-PHP détecté, utilisation des paramètres par défaut[/yellow]")
                
        except Exception as e:
            console.print(f"[red]❌ Erreur de détection: {e}[/red]")
            console.print("[yellow]⚠️ Utilisation des paramètres par défaut[/yellow]")
            
    def analyze_login_form(self, html_content):
        """Analyse le formulaire de login PHP"""
        console.print("\n[bold blue]📝 Analyse du formulaire de login...[/bold blue]")
        
        # Patterns pour les formulaires de login PHP
        form_patterns = [
            r'<form[^>]*action=["\'][^"\']*["\'][^>]*>(.*?)</form>',
            r'<input[^>]*name=["\']([^"\']*)["\'][^>]*type=["\']text["\']',
            r'<input[^>]*name=["\']([^"\']*)["\'][^>]*type=["\']password["\']',
            r'<input[^>]*name=["\']([^"\']*)["\'][^>]*type=["\']submit["\']'
        ]
        
        username_fields = []
        password_fields = []
        submit_fields = []
        
        # Rechercher les champs username
        for match in re.finditer(form_patterns[1], html_content, re.IGNORECASE):
            field_name = match.group(1)
            if any(keyword in field_name.lower() for keyword in ['user', 'login', 'email', 'name']):
                username_fields.append(field_name)
                
        # Rechercher les champs password
        for match in re.finditer(form_patterns[2], html_content, re.IGNORECASE):
            password_fields.append(match.group(1))
            
        # Rechercher les champs submit
        for match in re.finditer(form_patterns[3], html_content, re.IGNORECASE):
            submit_fields.append(match.group(1))
            
        if username_fields and password_fields:
            self.login_form_data = {
                'username_field': username_fields[0],
                'password_field': password_fields[0],
                'submit_field': submit_fields[0] if submit_fields else 'submit'
            }
            
            console.print(f"[green]✅ Formulaire détecté:[/green]")
            console.print(f"  • Username: {self.login_form_data['username_field']}")
            console.print(f"  • Password: {self.login_form_data['password_field']}")
            console.print(f"  • Submit: {self.login_form_data['submit_field']}")
        else:
            console.print("[yellow]⚠️ Formulaire de login non détecté automatiquement[/yellow]")
            
    def show_available_modules(self):
        """Affiche les modules disponibles avec optimisation PHP"""
        console.print("\n[bold yellow]📦 Modules de scan disponibles[/bold yellow]")
        
        table = Table(title="Modules de détection (optimisés pour PHP)", box=box.ROUNDED)
        table.add_column("Module", style="cyan", no_wrap=True)
        table.add_column("Description", style="white")
        table.add_column("Sévérité", style="yellow")
        table.add_column("PHP/XAMPP", style="green")
        
        for name, meta in MODULE_META.items():
            severity_color = {
                "critical": "red",
                "high": "orange3", 
                "medium": "yellow",
                "low": "green"
            }.get(meta.get("severity", "medium").lower(), "white")
            
            # Modules particulièrement pertinents pour PHP
            php_relevant = self.is_php_site and name in ['log_inject', 'sensitive', 'insufficient']
            php_indicator = "✅" if php_relevant else "⚪"
            
            table.add_row(
                name,
                meta["description"][:80] + "..." if len(meta["description"]) > 80 else meta["description"],
                f"[{severity_color}]{meta.get('severity', 'medium')}[/{severity_color}]",
                php_indicator
            )
            
        console.print(table)
        
        if self.is_php_site:
            console.print("\n[dim]💡 Les modules marqués ✅ sont particulièrement pertinents pour les applications PHP[/dim]")
            
    def select_modules(self):
        """Permet à l'utilisateur de sélectionner les modules avec recommandations PHP"""
        console.print("\n[bold yellow]🔧 Sélection des modules[/bold yellow]")
        
        # Options de sélection
        console.print("[dim]Options disponibles:[/dim]")
        console.print("  • [green]php[/green] - Modules recommandés pour PHP/XAMPP")
        console.print("  • [green]all[/green] - Exécuter tous les modules")
        console.print("  • [green]quick[/green] - Modules rapides seulement")
        console.print("  • [green]custom[/green] - Sélection personnalisée")
        
        if self.is_php_site:
            choice = Prompt.ask(
                "[cyan]Choisissez une option[/cyan]",
                choices=["php", "all", "quick", "custom"],
                default="php"
            )
        else:
            choice = Prompt.ask(
                "[cyan]Choisissez une option[/cyan]",
                choices=["all", "quick", "custom"],
                default="quick"
            )
        
        if choice == "php":
            # Modules spécifiques PHP
            php_modules = ['log_inject', 'sensitive', 'insufficient']
            self.selected_modules = [m for m in php_modules if m in MODULE_REGISTRY]
            console.print(f"[green]✅ {len(self.selected_modules)} modules PHP sélectionnés[/green]")
            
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
        config_table.add_row("Type de serveur", "PHP/XAMPP" if self.is_php_site else "Inconnu")
        config_table.add_row("Modules sélectionnés", str(len(self.selected_modules)))
        config_table.add_row("Modules", ", ".join(self.selected_modules))
        
        if self.login_form_data:
            config_table.add_row("Formulaire login", "Détecté automatiquement")
            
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
        
        # Optimisations pour PHP/XAMPP
        if self.is_php_site:
            self.config.target.timeout = 15  # Timeout plus long pour PHP
            self.config.scan.delay_between_requests = 0.2  # Délai plus long
            console.print("[dim]• Configuration optimisée pour PHP/XAMPP[/dim]")
            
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
                    # Continuer avec les autres modules même si celui-ci échoue
                    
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
        
        filename = f"php_scan_{scan_result.scan_id[:8]}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = results_dir / filename
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(scan_result.to_dict(), f, indent=2, ensure_ascii=False)
            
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
        summary_table.add_row("Type serveur", "PHP/XAMPP" if self.is_php_site else "Inconnu")
        summary_table.add_row("Modules exécutés", str(len(scan_result.modules_run)))
        summary_table.add_row("Total findings", str(total_findings))
        summary_table.add_row("Durée", f"{scan_result.completed_at}")
        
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
            if self.is_php_site:
                console.print("\n[green]✅ Aucune vulnérabilité critique détectée sur ce serveur PHP![/green]")
                console.print("[dim]💡 Considérez vérifier manuellement les logs PHP et la configuration XAMPP[/dim]")
            else:
                console.print("\n[green]✅ Aucune vulnérabilité détectée![/green]")
                
    def run(self):
        """Point d'entrée principal"""
        try:
            self.display_banner()
            self.get_target_url()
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
    cli = PHPXAMPPCLI()
    cli.run()

if __name__ == "__main__":
    main()
