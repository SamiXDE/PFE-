#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║     Simple CLI Security Scanner — Interface Simplifiée          ║
║     Usage: python simple_scan.py                                 ║
╚══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations

import sys
import os
from pathlib import Path

# Assurer que le dossier racine est dans le path
sys.path.insert(0, str(Path(__file__).parent))

from orchestrator import ScanOrchestrator, load_orchestrator_config
from orchestrator.utils import print_banner, print_report_summary, save_json_report, generate_html_report
from rich.console import Console
from rich.prompt import Prompt, Confirm, IntPrompt
from rich.table import Table
from rich.panel import Panel

console = Console()


def display_engines():
    """Affiche les moteurs disponibles avec description."""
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
        ("5", "SQL Injection", "A03:2025", "Injection SQL, error-based, boolean-based, time-based"),
        ("6", "Exception Lab (pentest-assistant)", "A10:2025", "Erreurs, stack traces, debug, logs"),
        ("7", "Supply Chain Lab", "A08:2025", "Dépendances, SRI, CDN, typosquat"),
        ("8", "Crypto Lab", "A04:2025", "TLS, secrets, entropie, stockage mots de passe"),
        ("9", "Auth Lab", "A07:2025", "Brute-force, sessions, JWT, MFA, reset MDP"),
        ("10", "TOUS LES MOTEURS", "OWASP", "Tous les moteurs enregistrés dans l’orchestrateur"),
    ]
    
    for num, name, owasp, desc in engines:
        table.add_row(num, name, owasp, desc)
    
    console.print(table)
    console.print()


def select_engines():
    """Permet à l'utilisateur de sélectionner les moteurs."""
    display_engines()
    
    while True:
        choice = Prompt.ask(
            "🎯 Sélectionnez les moteurs à exécuter (ex: 1,3,4 ou 10 pour tout)",
            default="10"
        )
        
        try:
            if choice == "10":
                return ["all"]
            
            selected_nums = [int(x.strip()) for x in choice.split(",")]
            valid_choices = set(range(1, 10))
            
            if all(num in valid_choices for num in selected_nums):
                engine_map = {
                    1: "broken_access",
                    2: "misconfiguration",
                    3: "integrity",
                    4: "logging",
                    5: "sqli",
                    6: "exception_lab",
                    7: "supply_chain_lab",
                    8: "crypto_lab",
                    9: "auth_lab",
                }
                
                engines = []
                for num in selected_nums:
                    engines.append(engine_map[num])
                
                # Supprimer les doublons
                engines = list(set(engines))
                
                if engines:
                    return engines
                else:
                    console.print("[red]❌ Aucun moteur valide sélectionné[/red]")
            else:
                console.print("[red]❌ Choix invalide. Utilisez 1–9 ou 10 pour tout[/red]")
                
        except ValueError:
            console.print("[red]❌ Format invalide. Utilisez des nombres séparés par des virgules[/red]")


def get_target_url():
    """Demande l'URL de la cible."""
    console.print(Panel.fit(
        "🌐 Veuillez entrer l'URL de la cible à scanner",
        title="Configuration du Scan"
    ))
    
    while True:
        target = Prompt.ask("📍 URL de la cible", default="http://localhost:3000")
        
        if target.startswith(("http://", "https://")):
            return target
        else:
            console.print("[red]❌ L'URL doit commencer par http:// ou https://[/red]")


def confirm_scan(engines, target):
    """Demande confirmation avant de lancer le scan."""
    console.print("\n" + "="*60)
    console.print(f"[bold cyan]🎯 Cible :[/bold cyan] {target}")
    
    if "all" in engines:
        console.print("[bold green]🚀 Moteurs :[/bold green] TOUS (orchestrateur — tous les adaptateurs)")
    else:
        engine_names = {
            "broken_access": "Broken Access Control (A01)",
            "misconfiguration": "Security Misconfiguration (A02)",
            "integrity": "Software & Data Integrity (A08)",
            "logging": "Security Logging (A09)",
            "sqli": "SQL Injection (A03)",
            "exception_lab": "Exception Lab (A10)",
            "supply_chain_lab": "Supply Chain Lab (A08)",
            "crypto_lab": "Crypto Lab (A04)",
            "auth_lab": "Auth Lab (A07)",
        }
        selected_names = [engine_names[e] for e in engines]
        console.print(f"[bold green]🚀 Moteurs :[/bold green] {', '.join(selected_names)}")
    
    console.print("="*60 + "\n")
    
    return Confirm.ask("🔥 Lancer le scan maintenant ?", default=True)


def main():
    """Fonction principale de la CLI simplifiée."""
    try:
        # Banner
        print_banner(console)
        
        console.print(Panel.fit(
            "🛡️  Interface Simplifiée de Security Scanner\n"
            "Scannez facilement vos applications web",
            title="PFE Security Scanner"
        ))
        
        # Sélection des moteurs
        engines = select_engines()
        
        # URL cible
        target = get_target_url()
        
        # Confirmation
        if not confirm_scan(engines, target):
            console.print("[yellow]❌ Scan annulé[/yellow]")
            return
        
        # Configuration
        cfg = load_orchestrator_config()
        cfg.target_url = target
        
        # Lancement du scan
        orch = ScanOrchestrator(config=cfg)
        
        console.print(f"\n[bold green]🚀 Lancement du scan sur {target}...[/bold green]\n")
        
        if "all" in engines:
            report = orch.run_all_scans(target)
        else:
            report = orch.run_engines(engines, target)
        
        # Résultats
        print_report_summary(console, report)

        # Sauvegarde automatique des rapports
        output_dir = cfg.output_dir if hasattr(cfg, 'output_dir') else "orchestrator_results"
        json_path = save_json_report(report, output_dir)
        html_path = generate_html_report(report, output_dir)

        console.print(f"\n[green]💾 Rapports enregistrés dans : [bold]{output_dir}[/bold][/green]")
        console.print(f"   • JSON: {json_path.name}")
        console.print(f"   • HTML: {html_path.name}")

        # Sauvegarde en base de données
        try:
            from basedonnee.save_results import save_scan_and_vulnerabilities_to_db
            scan_db_id = save_scan_and_vulnerabilities_to_db(report)
            if scan_db_id is not None:
                console.print(f"[cyan]✔️ Résultats du scan enregistrés en base de données (scan_id={scan_db_id})[/cyan]")
            else:
                console.print(f"[red]❌ Échec intelligent : la sauvegarde en base a échoué (voir logs).[/red]")
        except Exception as db_exc:
            console.print(f"[red]❌ Erreur lors de la sauvegarde en base : {db_exc}[/red]")

        # Statistiques finales
        critical = report.findings_by_severity.get("critical", 0)
        high = report.findings_by_severity.get("high", 0)

        if critical > 0:
            console.print(f"\n[bold red]🚨 {critical} vulnérabilité(s) CRITIQUE(S) détectée(s) ![/bold red]")
        elif high > 0:
            console.print(f"\n[bold yellow]⚠️  {high} vulnérabilité(s) ÉLEVÉE(S) détectée(s)[/bold yellow]")
        else:
            console.print("\n[bold green]✅ Aucune vulnérabilité critique détectée[/bold green]")
        
    except KeyboardInterrupt:
        console.print("\n[yellow]❌ Scan interrompu par l'utilisateur[/yellow]")
    except Exception as e:
        console.print(f"\n[red]❌ Erreur : {e}[/red]")
        sys.exit(1)


if __name__ == "__main__":
    main()
