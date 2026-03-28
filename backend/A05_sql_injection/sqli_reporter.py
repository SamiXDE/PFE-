#!/usr/bin/env python3
"""
sqli_reporter.py - Generation de rapports (JSON, CLI, HTML)
"""
import json
import time
from datetime import datetime
from typing import List, Dict
from colorama import Fore, Style, init

init(autoreset=True)


class ReportGenerator:
    """Génère des rapports structurés pour les vulnérabilités détectées."""

    def __init__(self, output_format: str = 'cli'):
        self.output_format = output_format
        self.report_data = {
            'scan_info': {
                'tool': 'SQLi Scanner Professional',
                'version': '2.0.0',
                'timestamp': datetime.now().isoformat(),
            },
            'target': '',
            'vulnerabilities': [],
            'summary': {
                'total': 0,
                'high': 0,
                'medium': 0,
                'low': 0,
            }
        }

    def set_target(self, target: str):
        """Définit la cible du scan."""
        self.report_data['target'] = target

    def add_vulnerability(self, vuln: Dict):
        """Ajoute une vulnérabilité au rapport."""
        self.report_data['vulnerabilities'].append(vuln)
        self.report_data['summary']['total'] += 1

        confidence = vuln.get('confidence', 'LOW').upper()
        if confidence == 'HIGH':
            self.report_data['summary']['high'] += 1
        elif confidence == 'MEDIUM':
            self.report_data['summary']['medium'] += 1
        else:
            self.report_data['summary']['low'] += 1

    # ==========================================================================
    # EXPORT JSON
    # ==========================================================================
    def export_json(self, filepath: str = 'sqli_report.json') -> str:
        """Exporte le rapport en format JSON."""
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(self.report_data, f, indent=2, ensure_ascii=False)
        return filepath

    # ==========================================================================
    # AFFICHAGE CLI
    # ==========================================================================
    def print_cli(self, verbose: bool = True):
        """Affiche le rapport dans le terminal avec coloration."""
        print("\n" + "=" * 80)
        print(f"{Fore.CYAN} RAPPORT SQL INJECTION{Style.RESET_ALL}")
        print("=" * 80)

        # Info scan
        print(f"\n{Fore.WHITE}Cible:{Style.RESET_ALL} {self.report_data['target']}")
        print(f"{Fore.WHITE}Date:{Style.RESET_ALL} {self.report_data['scan_info']['timestamp']}")

        # Résumé
        print(f"\n{Fore.YELLOW} RÉSUMÉ{Style.RESET_ALL}")
        print(f"  Total vulnérabilités: {self.report_data['summary']['total']}")
        print(f"  {Fore.RED}HIGH:{Style.RESET_ALL}   {self.report_data['summary']['high']}")
        print(f"  {Fore.YELLOW}MEDIUM:{Style.RESET_ALL} {self.report_data['summary']['medium']}")
        print(f"  {Fore.GREEN}LOW:{Style.RESET_ALL}    {self.report_data['summary']['low']}")

        # Détails vulnérabilités
        if self.report_data['vulnerabilities']:
            print(f"\n{Fore.RED}[!] VULNÉRABILITÉS DÉTAILLÉES{Style.RESET_ALL}")
            print("-" * 80)

            for i, vuln in enumerate(self.report_data['vulnerabilities'], 1):
                self._print_vuln_cli(vuln, i, verbose)
        else:
            print(f"\n{Fore.GREEN}[OK] Aucune vulnérabilité détectée{Style.RESET_ALL}")

        print("\n" + "=" * 80)

    def _print_vuln_cli(self, vuln: Dict, index: int, verbose: bool):
        """Affiche une vulnérabilité en CLI."""
        confidence = vuln.get('confidence', 'LOW')
        color = Fore.RED if confidence == 'HIGH' else (
            Fore.YELLOW if confidence == 'MEDIUM' else Fore.GREEN
        )

        print(f"\n{color}[#{index}] {vuln.get('parameter', 'N/A')}{Style.RESET_ALL}")
        print(f"  {Fore.WHITE}Type:{Style.RESET_ALL}        {vuln.get('type', 'N/A')}")
        print(f"  {Fore.WHITE}Confiance:{Style.RESET_ALL}    {color}{confidence}{Style.RESET_ALL}")
        print(f"  {Fore.WHITE}Payload:{Style.RESET_ALL}     {vuln.get('payload', 'N/A')}")
        print(f"  {Fore.WHITE}Preuve:{Style.RESET_ALL}      {vuln.get('evidence', 'N/A')[:100]}")

        if vuln.get('backend'):
            print(f"  {Fore.WHITE}Backend:{Style.RESET_ALL}     {vuln.get('backend')}")

        if verbose and vuln.get('reproducible_request'):
            req = vuln['reproducible_request']
            print(f"  {Fore.WHITE}URL:{Style.RESET_ALL}       {req.get('url', 'N/A')[:80]}")

        if vuln.get('exploitation_data'):
            print(f"  {Fore.MAGENTA}Exploitation:{Style.RESET_ALL} {vuln['exploitation_data']}")

        if vuln.get('page_excerpt'):
            print(f"  {Fore.WHITE}Extrait:{Style.RESET_ALL}      {vuln.get('page_excerpt')[:100]}")

    # ==========================================================================
    # EXPORT HTML (Optionnel)
    # ==========================================================================
    def export_html(self, filepath: str = 'sqli_report.html') -> str:
        """Exporte le rapport en format HTML."""
        html = f"""
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Rapport SQL Injection</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; }}
        .header {{ background: #2c3e50; color: white; padding: 20px; }}
        .summary {{ background: #ecf0f1; padding: 15px; margin: 20px 0; }}
        .vuln {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; }}
        .high {{ border-left: 5px solid #e74c3c; }}
        .medium {{ border-left: 5px solid #f39c12; }}
        .low {{ border-left: 5px solid #27ae60; }}
        table {{ width: 100%; border-collapse: collapse; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Rapport SQL Injection</h1>
        <p>Cible: {self.report_data['target']}</p>
        <p>Date: {self.report_data['scan_info']['timestamp']}</p>
    </div>
    
    <div class="summary">
        <h2> Résumé</h2>
        <table>
            <tr><th>Total</th><th>HIGH</th><th>MEDIUM</th><th>LOW</th></tr>
            <tr>
                <td>{self.report_data['summary']['total']}</td>
                <td style="color: #e74c3c;">{self.report_data['summary']['high']}</td>
                <td style="color: #f39c12;">{self.report_data['summary']['medium']}</td>
                <td style="color: #27ae60;">{self.report_data['summary']['low']}</td>
            </tr>
        </table>
    </div>
    
    <h2>[!] Vulnérabilités</h2>
"""

        for vuln in self.report_data['vulnerabilities']:
            confidence_class = vuln.get('confidence', 'LOW').lower()
            html += f"""
    <div class='vuln'>
        <h3>{vuln.get('parameter')} - {vuln.get('type')}</h3>
        <p><strong>Confiance:</strong> {vuln.get('confidence')}</p>
        <p><strong>Payload:</strong> {vuln.get('payload')}</p>
        <p><strong>Preuve:</strong> {vuln.get('evidence', 'N/A')}</p>
        {"<p><strong>Backend:</strong> " + vuln.get('backend', 'N/A') + "</p>" if vuln.get('backend') else ""}
        {"<p><strong>Extrait:</strong> " + vuln.get('page_excerpt', '') + "</p>" if vuln.get('page_excerpt') else ""}
    </div>
"""

        html += """
</body>
</html>
"""

        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html)

        return filepath

    # ==========================================================================
    # FORMAT VULNÉRABILITÉ STANDARD
    # ==========================================================================
    @staticmethod
    def format_vulnerability(param: str, payload: str, detection_type: str,
                             evidence: str, confidence: str,
                             backend: str = None, url: str = None,
                             exploitation_data: str = None,
                             page_excerpt: str = None) -> Dict:
        """
        Formate une vulnérabilité selon le standard du rapport.
        """
        vuln = {
            'parameter': param,
            'type': detection_type,
            'confidence': confidence,
            'payload': payload,
            'evidence': evidence,
            'timestamp': time.time(),
            'cwe': 'CWE-89',
            'reproducible_request': {
                'method': 'GET',
                'url': url or ''
            }
        }

        if backend:
            vuln['backend'] = backend

        if exploitation_data:
            vuln['exploitation_data'] = exploitation_data

        if page_excerpt:
            vuln['page_excerpt'] = page_excerpt

        return vuln
